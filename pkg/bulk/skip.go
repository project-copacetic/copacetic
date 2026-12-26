package bulk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/distribution/reference"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/project-copacetic/copacetic/pkg/helm"
	"github.com/project-copacetic/copacetic/pkg/patch"
	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
)

// skipCheckResult encapsulates the decision about whether to skip patching an image.
type skipCheckResult struct {
	ShouldSkip  bool
	Reason      string
	ResolvedTag string // The existing tag if skipping, otherwise the tag to create
}

var archTagSuffixSet = struct {
	sync.Once
	values map[string]struct{}
}{}

func knownArchTagSuffixes() map[string]struct{} {
	archTagSuffixSet.Do(func() {
		suffixes := patch.ArchTagSuffixes()
		values := make(map[string]struct{}, len(suffixes))
		for _, suffix := range suffixes {
			values[suffix] = struct{}{}
		}
		archTagSuffixSet.values = values
	})
	return archTagSuffixSet.values
}

// isArchSpecificTag reports whether tag is an architecture-specific variant of baseTag
// (e.g. "3.18.0-patched-386" for baseTag "3.18.0-patched").
// It checks against the suffixes derived from Copa's validPlatforms list.
func isArchSpecificTag(tag, baseTag string) bool {
	prefix := baseTag + "-"
	if !strings.HasPrefix(tag, prefix) {
		return false
	}
	_, found := knownArchTagSuffixes()[tag[len(prefix):]]
	return found
}

// existingPatchTags are the revisions of one patched tag found in its repository.
type existingPatchTags struct {
	revisions []string // ascending; the last one is the latest
	next      string   // the tag for a new patch, which does not exist yet
	all       []string // every tag in the repository
}

// discoverExistingPatchTags finds the tags "<baseTag>" and "<baseTag>-N" in the
// repository, without architecture-specific tags such as "<baseTag>-386".
//
// A tag does not show which image it was made from: another job can have a template that
// gives the same one, and a target registry keeps only the last part of a repository.
// isRevision therefore decides whether the latest one, also "<baseTag>" itself, is a
// patched image of this source.
func discoverExistingPatchTags(repo, baseTag string, isRevision func(tag string) (bool, error)) (existingPatchTags, error) {
	repository, err := name.NewRepository(repo)
	if err != nil {
		return existingPatchTags{}, fmt.Errorf("failed to parse repository name '%s': %w", repo, err)
	}

	allTags, err := listAllTags(repository)
	var registryErr *transport.Error
	if errors.As(err, &registryErr) && registryErr.StatusCode == http.StatusNotFound {
		// The first push creates the repository.
		log.Debugf("Repository '%s' does not exist yet", repo)
	} else if err != nil {
		return existingPatchTags{}, err
	}

	type patchTag struct {
		tag     string
		version int
	}

	matching := make([]patchTag, 0, len(allTags))
	for _, tag := range allTags {
		version, ok := patchTagVersion(tag, baseTag)
		if ok {
			matching = append(matching, patchTag{tag: tag, version: version})
		}
	}

	// Sort by version number (ascending)
	sort.Slice(matching, func(i, j int) bool {
		return matching[i].version < matching[j].version
	})

	for len(matching) > 0 {
		latest := matching[len(matching)-1].tag
		ok, err := isRevision(latest)
		if err != nil {
			return existingPatchTags{}, fmt.Errorf("failed to read the origin of '%s:%s': %w", repo, latest, err)
		}
		if ok {
			break
		}
		log.Debugf("'%s:%s' is not a patched image of this source", repo, latest)
		matching = matching[:len(matching)-1]
	}

	result := existingPatchTags{revisions: make([]string, len(matching)), all: allTags}
	for i, match := range matching {
		result.revisions[i] = match.tag
	}
	result.next = nextPatchTag(baseTag, result.revisions, allTags)
	return result, nil
}

// plainTagTemplate matches a target template that only puts text around the source tag.
var plainTagTemplate = regexp.MustCompile(`^[^{}]*\{\{-?\s*\.SourceTag\s*-?\}\}([^{}]*)$`)

// sharesTagNames reports whether the output of another source tag can have the name of
// the job's output or of a revision of it, which is "<base>-N". It cannot if the target
// template puts something after the source tag that has more than digits and hyphens:
// "<source>-N-patched" is no "<source>-patched-N". With the template "{{ .SourceTag }}-2",
// however, source tag "7.0-2" gives "7.0-2-2", the second revision of "7.0-2". Any other
// template, such as one with a condition, can give two source tags the same output.
func (j *patchJob) sharesTagNames() bool {
	if j.target.Tag == "" {
		return false // The default is "{{ .SourceTag }}-patched".
	}
	match := plainTagTemplate.FindStringSubmatch(j.target.Tag)
	// "-}}" removes the white space after it, which cannot be part of a tag anyway.
	return match == nil || strings.Trim(match[1], "-0123456789 \t\r\n") == ""
}

// madeFromSource reports whether the image with tag in the job's target repository
// records the job's source as the image it was made from. The platforms of an index
// that record another source belong to that one, so the tag is not the job's alone.
// The source can be recorded by digest only, which does not say which tag it had.
func madeFromSource(ctx context.Context, j *patchJob, tag string) (bool, error) {
	recorded, err := recordedBaseImages(ctx, imageRef{repo: j.base.repo, tag: tag}.String())
	if err != nil {
		return false, err
	}
	input, err := patch.SelectedInput(ctx, j.source.String())
	if err != nil {
		return false, err
	}
	// The image can be older than a source policy that selects another input.
	sources := []reference.Named{}
	for _, source := range []string{j.source.String(), input} {
		named, err := reference.ParseNormalizedNamed(source)
		if err != nil {
			return false, err
		}
		sources = append(sources, named)
	}
	return len(recorded) > 0 && !slices.ContainsFunc(recorded, func(base string) bool {
		named, err := reference.ParseNormalizedNamed(base)
		if err != nil {
			return true
		}
		return !slices.ContainsFunc(sources, func(source reference.Named) bool { return sameSource(named, source, !j.sharesTagNames()) })
	}), nil
}

// sameSource reports whether an image that records base was made from source. A digest
// does not say which tag it had, so tagsDiffer has to be true to accept one: the name of
// the image then tells.
func sameSource(base, source reference.Named, tagsDiffer bool) bool {
	if helm.CanonicalRepository(base.Name()) != helm.CanonicalRepository(source.Name()) {
		return false
	}
	// No tag and no digest means "latest".
	recorded, hasTag := reference.TagNameOnly(base).(reference.Tagged)
	wanted, wantsTag := reference.TagNameOnly(source).(reference.Tagged)
	if hasTag && wantsTag {
		return recorded.Tag() == wanted.Tag()
	}
	recordedDigest, hasDigest := base.(reference.Digested)
	wantedDigest, wantsDigest := source.(reference.Digested)
	if hasDigest && wantsDigest {
		return recordedDigest.Digest() == wantedDigest.Digest()
	}
	return tagsDiffer
}

// linuxImages returns the images of an index and of the indexes in it, except those for
// another operating system than Linux. Copa makes only Linux images, and a child does not
// have to name its platform.
func linuxImages(index v1.ImageIndex) ([]v1.Image, error) {
	manifest, err := index.IndexManifest()
	if err != nil {
		return nil, err
	}
	var images []v1.Image
	for i := range manifest.Manifests {
		child := &manifest.Manifests[i]
		switch {
		case child.MediaType.IsIndex():
			nested, err := index.ImageIndex(child.Digest)
			if err != nil {
				return nil, err
			}
			below, err := linuxImages(nested)
			if err != nil {
				return nil, err
			}
			images = append(images, below...)
		case child.MediaType.IsImage() && (child.Platform == nil || child.Platform.OS == "" || child.Platform.OS == linuxOS):
			img, err := index.Image(child.Digest)
			if err != nil {
				return nil, err
			}
			images = append(images, img)
		}
	}
	return images, nil
}

// recordedBaseImages reads the BaseImage labels, in which Copa records the
// source of a patched image, from every platform of an image. It can be
// overridden in tests.
var recordedBaseImages = func(ctx context.Context, image string) ([]string, error) {
	ref, err := name.ParseReference(image)
	if err != nil {
		return nil, err
	}
	desc, err := remote.Get(ref, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain))
	if err != nil {
		return nil, err
	}
	var images []v1.Image
	if desc.MediaType.IsIndex() {
		index, err := desc.ImageIndex()
		if err != nil {
			return nil, err
		}
		if images, err = linuxImages(index); err != nil {
			return nil, err
		}
	} else {
		img, err := desc.Image()
		if err != nil {
			return nil, err
		}
		images = append(images, img)
	}
	var recorded []string
	for _, img := range images {
		config, err := img.ConfigFile()
		if err != nil {
			return nil, err
		}
		if base := config.Config.Labels["BaseImage"]; base != "" {
			recorded = append(recorded, base)
		}
	}
	return recorded, nil
}

// extractVersionNumber extracts the version number from a tag.
// Returns 0 for the base tag, N for base-N tags.
func extractVersionNumber(tag, baseTag string) int {
	version, _ := patchTagVersion(tag, baseTag)
	return version
}

func parsePatchTagVersionNumber(suffix string) (int, bool) {
	if suffix == "" {
		return 0, false
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return 0, false
		}
	}
	version, err := strconv.Atoi(suffix)
	if err != nil {
		return 0, false
	}
	return version, true
}

func patchTagVersion(tag, baseTag string) (int, bool) {
	if tag == baseTag {
		return 0, true
	}
	prefix := baseTag + "-"
	if !strings.HasPrefix(tag, prefix) {
		return 0, false
	}
	suffix := tag[len(prefix):]
	if suffix == "" {
		return 0, false
	}
	if _, found := knownArchTagSuffixes()[suffix]; found {
		return 0, false
	}
	return parsePatchTagVersionNumber(suffix)
}

// latestPatchTag returns the tag with the highest version number from the list.
func latestPatchTag(tags []string) string {
	if len(tags) == 0 {
		return ""
	}
	// Tags are already sorted by version number, so return the last one
	return tags[len(tags)-1]
}

// nextPatchTag computes the tag for a new patch: the base tag if there is no
// revision yet, otherwise the next version. It never returns a tag in allTags
// or one that reads as an architecture-specific tag.
func nextPatchTag(baseTag string, revisions, allTags []string) string {
	if len(revisions) == 0 && !slices.Contains(allTags, baseTag) {
		return baseTag
	}

	maxVersion := 0
	for _, tag := range revisions {
		maxVersion = max(maxVersion, extractVersionNumber(tag, baseTag))
	}

	existing := stringSet(allTags)
	for version := maxVersion + 1; ; version++ {
		next := fmt.Sprintf("%s-%d", baseTag, version)
		if _, taken := existing[next]; !taken && !isArchSpecificTag(next, baseTag) {
			return next
		}
	}
}

// reportIndex maps normalized image references to report file paths. An image
// has several reports if its platforms were scanned separately.
type reportIndex struct {
	path string              // the --report argument
	refs map[string][]string // normalized ref → file paths
}

// buildReportIndex reads a report file, or the JSON files in a flat directory,
// extracts ArtifactName from each, normalizes references, and builds a lookup map.
// Note: Only top-level JSON files are indexed; subdirectories are not scanned recursively.
func buildReportIndex(reportsPath string) (*reportIndex, error) {
	info, err := os.Stat(reportsPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read report path: %w", err)
	}
	files := []string{reportsPath}
	if info.IsDir() {
		entries, err := os.ReadDir(reportsPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read reports directory: %w", err)
		}
		files = files[:0]
		for _, entry := range entries {
			if entry.IsDir() {
				log.Debugf("Skipping subdirectory '%s' in reports directory (only top-level JSON files are indexed)", entry.Name())
				continue
			}
			if strings.HasSuffix(entry.Name(), ".json") {
				files = append(files, filepath.Join(reportsPath, entry.Name()))
			}
		}
	}

	idx := &reportIndex{path: reportsPath, refs: make(map[string][]string, len(files))}
	for _, filePath := range files {
		artifactName, err := readReportArtifactName(filePath)
		if err != nil {
			log.Warnf("Ignoring report '%s': %v", filePath, err)
			continue
		}

		if artifactName == "" {
			log.Warnf("Ignoring report '%s': it has no ArtifactName field, so it is unknown which image it describes", filePath)
			continue
		}

		ref := normalizeReportRef(artifactName)
		idx.refs[ref] = append(idx.refs[ref], filePath)
		log.Debugf("Indexed report: %s -> %s (from ArtifactName: %s)", ref, filePath, artifactName)
	}

	log.Infof("Built report index with %d entries from '%s'", len(idx.refs), reportsPath)
	return idx, nil
}

func normalizeReportRef(imageRef string) string {
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		log.Debugf("Failed to normalize reference '%s', using raw value: %v", imageRef, err)
		return imageRef
	}
	return ref.Name()
}

func readReportArtifactName(filePath string) (string, error) {
	data, err := os.ReadFile(filePath) // #nosec G304 - filePath is from controlled directory scan
	if err != nil {
		return "", err
	}
	if !json.Valid(data) {
		return "", fmt.Errorf("invalid JSON")
	}
	return extractTopLevelStringField(data, "ArtifactName")
}

func extractTopLevelStringField(data []byte, field string) (string, error) {
	i := skipJSONSpace(data, 0)
	if i >= len(data) || data[i] != '{' {
		return "", fmt.Errorf("expected JSON object")
	}
	i++
	var foundValue string

	for {
		i = skipJSONSpace(data, i)
		if i >= len(data) {
			return "", fmt.Errorf("unexpected end of JSON object")
		}
		if data[i] == '}' {
			return foundValue, nil
		}
		if data[i] != '"' {
			return "", fmt.Errorf("expected JSON object key")
		}

		keyStart := i
		var err error
		i, err = skipJSONString(data, i)
		if err != nil {
			return "", err
		}
		key, err := decodeJSONStringToken(data[keyStart:i])
		if err != nil {
			return "", err
		}

		i = skipJSONSpace(data, i)
		if i >= len(data) || data[i] != ':' {
			return "", fmt.Errorf("expected ':' after JSON object key")
		}
		i++
		i = skipJSONSpace(data, i)

		if key == field || strings.EqualFold(key, field) {
			if i < len(data) && data[i] == '"' {
				valueStart := i
				i, err = skipJSONString(data, i)
				if err != nil {
					return "", err
				}
				foundValue, err = decodeJSONStringToken(data[valueStart:i])
				if err != nil {
					return "", err
				}
			} else {
				valueStart := i
				i, err = skipJSONValue(data, i)
				if err != nil {
					return "", err
				}
				if !bytes.Equal(data[valueStart:i], []byte("null")) {
					return "", fmt.Errorf("field %q is not a string", field)
				}
			}
		} else {
			i, err = skipJSONValue(data, i)
			if err != nil {
				return "", err
			}
		}
		i = skipJSONSpace(data, i)
		if i >= len(data) {
			return "", fmt.Errorf("unexpected end after JSON value")
		}
		switch data[i] {
		case ',':
			i++
		case '}':
			return foundValue, nil
		default:
			return "", fmt.Errorf("expected ',' or '}' after JSON value")
		}
	}
}

func decodeJSONStringToken(token []byte) (string, error) {
	var value string
	if err := json.Unmarshal(token, &value); err != nil {
		return "", err
	}
	return value, nil
}

func skipJSONSpace(data []byte, i int) int {
	for i < len(data) {
		switch data[i] {
		case ' ', '\n', '\r', '\t':
			i++
		default:
			return i
		}
	}
	return i
}

func skipJSONString(data []byte, i int) (int, error) {
	if i >= len(data) || data[i] != '"' {
		return i, fmt.Errorf("expected JSON string")
	}
	i++
	for i < len(data) {
		switch data[i] {
		case '"':
			return i + 1, nil
		case '\\':
			i += 2
		default:
			i++
		}
	}
	return i, fmt.Errorf("unterminated JSON string")
}

func skipJSONValue(data []byte, i int) (int, error) {
	i = skipJSONSpace(data, i)
	if i >= len(data) {
		return i, fmt.Errorf("unexpected end of JSON value")
	}

	switch data[i] {
	case '"':
		return skipJSONString(data, i)
	case '{', '[':
		return skipJSONContainer(data, i)
	default:
		start := i
		for i < len(data) {
			switch data[i] {
			case ' ', '\n', '\r', '\t', ',', '}', ']':
				if start == i {
					return i, fmt.Errorf("empty JSON value")
				}
				return i, nil
			default:
				i++
			}
		}
		if start == i {
			return i, fmt.Errorf("empty JSON value")
		}
		return i, nil
	}
}

func skipJSONContainer(data []byte, i int) (int, error) {
	stack := []byte{data[i]}
	i++
	for i < len(data) && len(stack) > 0 {
		switch data[i] {
		case '"':
			var err error
			i, err = skipJSONString(data, i)
			if err != nil {
				return i, err
			}
		case '{', '[':
			stack = append(stack, data[i])
			i++
		case '}':
			if stack[len(stack)-1] != '{' {
				return i, fmt.Errorf("mismatched JSON object close")
			}
			stack = stack[:len(stack)-1]
			i++
		case ']':
			if stack[len(stack)-1] != '[' {
				return i, fmt.Errorf("mismatched JSON array close")
			}
			stack = stack[:len(stack)-1]
			i++
		default:
			i++
		}
	}
	if len(stack) > 0 {
		return i, fmt.Errorf("unterminated JSON container")
	}
	return i, nil
}

// lookup finds the reports whose ArtifactName names the given image.
func (idx *reportIndex) lookup(imageRef string) []string {
	if idx == nil {
		return nil
	}
	if paths, found := idx.refs[imageRef]; found {
		return paths
	}
	return idx.refs[normalizeReportRef(imageRef)]
}

// checkReportForVulnerabilities parses a vulnerability report file to check for fixable vulnerabilities.
// Returns (hasVulns, platform, error) where:
// - hasVulns=true means fixable vulnerabilities were found.
// - platform is the platform the report describes, or "" if it does not say.
// - error is set if the report couldn't be parsed or does not cover pkgTypes.
var checkReportForVulnerabilities = func(reportPath, scanner, pkgTypes, libraryPatchLevel string) (hasVulns bool, platform string, err error) {
	// Use existing report parsing from pkg/report
	updateManifest, err := report.TryParseScanReport(reportPath, scanner, pkgTypes, libraryPatchLevel)
	if err != nil {
		return false, "", fmt.Errorf("failed to parse report: %w", err)
	}

	if strings.TrimSpace(updateManifest.Metadata.OS.Type) == "" && !strings.Contains(pkgTypes, utils.PkgTypeLibrary) {
		return false, "", fmt.Errorf("the report has no OS information, so it says nothing about OS packages")
	}
	if updateManifest.OSNotExamined {
		return false, "", fmt.Errorf("the report has no result for OS packages, so they were not scanned")
	}

	return updateManifest.HasFixes(), reportPlatform(updateManifest), nil
}

// evaluatePatchAction decides from the reports of the latest existing patched
// image whether a new patch is needed. Without a usable report it is, also if one
// of the platforms that a patch would cover has no report. targets returns those
// platforms, and is called only if the reports themselves allow a skip.
func evaluatePatchAction(repo string, existing existingPatchTags, scanner string, reports *reportIndex, pkgTypes, libraryPatchLevel string,
	targets func() (patchTargets, error),
) skipCheckResult {
	patchNext := skipCheckResult{ResolvedTag: existing.next}

	latestTag := latestPatchTag(existing.revisions)
	if latestTag == "" {
		log.Debugf("No existing patched tags found for '%s', proceeding with tag '%s'", repo, existing.next)
		return patchNext
	}

	imageRef := fmt.Sprintf("%s:%s", repo, latestTag)
	reportPaths := reports.lookup(imageRef)
	if len(reportPaths) == 0 {
		log.Debugf("No report found for image '%s', proceeding with patch (fail-open)", imageRef)
		return patchNext
	}

	covered := make(map[string]struct{}, len(reportPaths))
	for _, reportPath := range reportPaths {
		log.Debugf("Checking vulnerability report '%s' for image '%s'", reportPath, imageRef)
		hasVulns, platform, err := checkReportForVulnerabilities(reportPath, scanner, pkgTypes, libraryPatchLevel)
		if err != nil {
			log.Warnf("Cannot use report '%s': %v. Proceeding with patch (fail-open).", reportPath, err)
			return patchNext
		}
		if hasVulns {
			log.Debugf("Fixable vulnerabilities found in report for '%s', re-patching with tag '%s'", imageRef, existing.next)
			return patchNext
		}
		covered[platform] = struct{}{}
	}

	required, err := targets()
	if err != nil || len(required.platforms) == 0 {
		// Patching reports what is wrong with the image or its platforms.
		log.Warnf("Cannot tell which platforms the reports of '%s' have to cover, so it is patched again: %v", imageRef, err)
		return patchNext
	}
	checked := make(map[string]struct{}, len(required.platforms))
	for i := range required.platforms {
		platform := platformName(&required.platforms[i])
		if _, twice := checked[platform]; twice {
			// They differ in something that a report does not say, such as the OS version.
			log.Infof("'%s' has several images for %s, and a report does not say which one it covers, so it is patched again", imageRef, platform)
			return patchNext
		}
		checked[platform] = struct{}{}
		_, ok := covered[platform]
		if !ok && required.single {
			_, ok = covered[""]
		}
		if !ok {
			log.Infof("No report of '%s' covers platform %s, so it is patched again", imageRef, platform)
			return patchNext
		}
	}

	log.Debugf("No fixable vulnerabilities found in report for '%s', skipping patch", imageRef)
	return skipCheckResult{
		ShouldSkip:  true,
		Reason:      "no fixable vulnerabilities",
		ResolvedTag: latestTag,
	}
}
