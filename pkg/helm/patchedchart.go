package helm

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/distribution/reference"
	"gopkg.in/yaml.v3"
)

type ImageMapping struct {
	OriginalRepo string
	OriginalTag  string
	PatchedRepo  string
	PatchedTag   string
}

type ValuePathMapping struct {
	ImageRepo      string
	ImageTag       string
	RepositoryPath string
	TagPath        string
	RegistryPath   string
	FullReference  bool
	// Prefix is the part of the image name that the chart adds in front of the
	// value at RepositoryPath, such as a global registry.
	Prefix string
}

// ResolveImageValuePaths finds every place in the chart values that sets one of
// the images, which are named as the chart renders them. rendered are all images of
// the chart: a place with the tag of another one does not belong to an image.
// explicitPaths adds a place, by repository, that cannot be detected.
func ResolveImageValuePaths(chartValues map[string]interface{}, images, rendered []ChartImage, explicitPaths map[string]string) ([]ValuePathMapping, error) {
	candidates := findRepositoryPaths(chartValues, "")
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].path < candidates[j].path })
	result := make([]ValuePathMapping, 0, len(images))
	owners := make(map[string]string)
	for _, image := range images {
		imageRef := image.Repository + ":" + image.Tag
		otherTags := otherRenderedTags(rendered, image)
		locations, exact := imageLocations(candidates, image, otherTags)
		if path, found := matchRepositoryKey(image.Repository, explicitPaths); found {
			explicit, detected := candidateAtPath(candidates, path)
			if !detected {
				explicit = repositoryCandidate{path: path + ".repository", tagPath: path + ".tag"}
			}
			// The path belongs to the tag it holds, or else to a tag that has no
			// place of its own.
			_, holdsOtherTag := otherTags[explicit.tag]
			switch {
			case holdsOtherTag:
			case !exact:
				locations = []repositoryCandidate{explicit}
			case (explicit.tag == image.Tag || len(otherTags) == 0) && !slices.Contains(locations, explicit):
				locations = append(locations, explicit)
			}
		}
		if len(locations) == 0 {
			return nil, fmt.Errorf("could not detect values path for image %q; set overrides.valuePath", imageRef)
		}
		// Only the image's own tag shows that several places hold the same image.
		for i := range locations {
			if !exact && (locations[i].value != locations[0].value || locations[i].tag != locations[0].tag) {
				return nil, fmt.Errorf("ambiguous values paths for image %q: %s; set overrides.valuePath", imageRef, joinPaths(locations))
			}
			path := locations[i].path
			if owner, taken := owners[path]; taken {
				return nil, fmt.Errorf("ambiguous values path %s: it would be set for both %q and %q", path, owner, imageRef)
			}
			owners[path] = imageRef
			result = append(result, locations[i].mapping(image))
		}
	}
	return result, nil
}

// imageLocations returns the places that hold the image. exact is false if none
// has the image's tag, as when the chart supplies a default for an empty tag.
func imageLocations(candidates []repositoryCandidate, image ChartImage, otherTags map[string]struct{}) (locations []repositoryCandidate, exact bool) {
	for _, exact := range []bool{true, false} {
		for _, matches := range []func(string, string) bool{sameRepository, samePathInOtherRegistry} {
			var found []repositoryCandidate
			for _, candidate := range candidates {
				if !matches(image.Repository, candidate.value) || exact != (candidate.tag == image.Tag) {
					continue
				}
				// A complete reference, or another rendered image's tag, is not
				// a default that the chart replaced with this image's tag.
				if _, holdsOtherTag := otherTags[candidate.tag]; !exact && (candidate.fullReference || holdsOtherTag) {
					continue
				}
				found = append(found, candidate)
			}
			if len(found) > 0 {
				return found, exact
			}
		}
	}
	return nil, false
}

// otherRenderedTags returns the other tags of the image's repository among images.
func otherRenderedTags(images []ChartImage, image ChartImage) map[string]struct{} {
	tags := make(map[string]struct{})
	for _, other := range images {
		if other.Tag != image.Tag && sameRepository(other.Repository, image.Repository) {
			tags[other.Tag] = struct{}{}
		}
	}
	return tags
}

func joinPaths(candidates []repositoryCandidate) string {
	paths := make([]string, len(candidates))
	for i := range candidates {
		paths[i] = candidates[i].path
	}
	return strings.Join(paths, ", ")
}

type repositoryCandidate struct {
	path, tagPath, registryPath, value, tag string
	fullReference                           bool
}

func (candidate *repositoryCandidate) mapping(image ChartImage) ValuePathMapping {
	mapping := ValuePathMapping{
		ImageRepo: image.Repository, ImageTag: image.Tag,
		RepositoryPath: candidate.path, TagPath: candidate.tagPath,
		RegistryPath: candidate.registryPath, FullReference: candidate.fullReference,
	}
	if prefix, ok := strings.CutSuffix(image.Repository, "/"+candidate.value); ok && candidate.registryPath == "" {
		mapping.Prefix = prefix
	}
	return mapping
}

func findRepositoryPaths(values map[string]interface{}, prefix string) []repositoryCandidate {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	pathOf := func(key string) string {
		if prefix == "" {
			return key
		}
		return prefix + "." + key
	}
	var results []repositoryCandidate
	for _, key := range keys {
		value := values[key]
		currentPath := pathOf(key)
		if key == "image" {
			if imageRef, ok := value.(string); ok && imageRef != "" {
				repo, tag, err := parseImageRef(imageRef)
				if err == nil {
					candidate := repositoryCandidate{path: currentPath, value: repo, tag: tag, fullReference: true}
					// An untagged image takes its tag from a value beside it, if there is one.
					if repo == imageRef {
						for _, tagKey := range []string{"imageTag", "tag"} {
							if tag, ok := values[tagKey].(string); ok {
								candidate.tag, candidate.tagPath, candidate.fullReference = tag, pathOf(tagKey), false
								break
							}
						}
					}
					candidate.setRegistry(values, pathOf("registry"))
					results = append(results, candidate)
				}
			}
		}
		child, ok := value.(map[string]interface{})
		if !ok {
			continue
		}
		for _, imageKey := range []string{"repository", "name"} {
			imageRepo, ok := child[imageKey].(string)
			if !ok || imageRepo == "" {
				continue
			}
			candidate := repositoryCandidate{path: currentPath + "." + imageKey, value: imageRepo}
			if tag, ok := child["tag"].(string); ok {
				candidate.tag = tag
				candidate.tagPath = currentPath + ".tag"
			}
			candidate.setRegistry(child, currentPath+".registry")
			results = append(results, candidate)
			break
		}
		results = append(results, findRepositoryPaths(child, currentPath)...)
	}
	return results
}

func (candidate *repositoryCandidate) setRegistry(values map[string]interface{}, path string) {
	if registry, ok := values["registry"].(string); ok && registry != "" {
		candidate.value = strings.TrimSuffix(registry, "/") + "/" + candidate.value
		candidate.registryPath = path
	}
}

func candidateAtPath(candidates []repositoryCandidate, path string) (repositoryCandidate, bool) {
	for _, candidate := range candidates {
		base := strings.TrimSuffix(strings.TrimSuffix(candidate.path, ".repository"), ".name")
		if candidate.path == path || base == path {
			return candidate, true
		}
	}
	return repositoryCandidate{}, false
}

// BuildPatchedChart creates local wrapper chart files and embeds the original archive.
func BuildPatchedChart(original *Chart, chartSpec ChartSourceSpec, mappings []ImageMapping, valuePaths []ValuePathMapping) (*Chart, error) {
	if original == nil {
		return nil, fmt.Errorf("original chart is nil")
	}
	overrideValues, err := buildOverrideValues(original.Metadata.Name, mappings, valuePaths)
	if err != nil {
		return nil, err
	}
	repository, err := sanitizeRepository(chartSpec.Repository)
	if err != nil {
		return nil, err
	}
	version, err := patchedChartVersion(original, repository, mappings, overrideValues)
	if err != nil {
		return nil, err
	}
	return &Chart{
		Metadata: Metadata{
			APIVersion: "v2", Name: original.Metadata.Name + "-patched",
			Version:     version,
			Description: fmt.Sprintf("Copa-patched version of %s %s", original.Metadata.Name, original.Metadata.Version),
			Type:        "application",
			Annotations: map[string]string{
				"copa.sh/source-chart": original.Metadata.Name, "copa.sh/source-version": original.Metadata.Version,
				"copa.sh/source-repository": repository,
			},
			Dependencies: []Dependency{{Name: original.Metadata.Name, Version: original.Metadata.Version, Repository: repository}},
		},
		Values: overrideValues, Archive: original.Archive,
	}, nil
}

type (
	ChartSourceSpec struct{ Name, Version, Repository string }
	imageMappingKey struct{ repository, tag string }
)

func buildOverrideValues(subchartName string, mappings []ImageMapping, valuePaths []ValuePathMapping) (map[string]interface{}, error) {
	lookup := make(map[imageMappingKey]ImageMapping, len(mappings))
	for _, mapping := range mappings {
		lookup[imageMappingKey{CanonicalRepository(mapping.OriginalRepo), mapping.OriginalTag}] = mapping
	}
	subchartValues := make(map[string]interface{})
	for i := range valuePaths {
		valuePath := &valuePaths[i]
		patched, found := lookup[imageMappingKey{CanonicalRepository(valuePath.ImageRepo), valuePath.ImageTag}]
		if !found {
			return nil, fmt.Errorf("no patched mapping found for image %q", valuePath.ImageRepo+":"+valuePath.ImageTag)
		}
		if !valuePath.FullReference && valuePath.TagPath == "" {
			return nil, fmt.Errorf("no writable tag path found for image %q", valuePath.ImageRepo+":"+valuePath.ImageTag)
		}
		repository := patched.PatchedRepo
		switch {
		case valuePath.RegistryPath != "":
			named, err := reference.ParseNormalizedNamed(patched.PatchedRepo)
			if err != nil {
				return nil, fmt.Errorf("invalid patched repository %q: %w", patched.PatchedRepo, err)
			}
			setNestedValue(subchartValues, valuePath.RegistryPath, reference.Domain(named))
			repository = reference.Path(named)
		case valuePath.Prefix != "":
			remainder, ok := strings.CutPrefix(patched.PatchedRepo, valuePath.Prefix+"/")
			if !ok {
				remainder, ok = strings.CutPrefix(CanonicalRepository(patched.PatchedRepo), valuePath.Prefix+"/")
			}
			// Otherwise keep the full name: a chart may add the prefix only to an
			// unqualified value. Rendering the wrapper shows whether that works.
			if ok {
				repository = remainder
			}
		}
		if valuePath.FullReference {
			setNestedValue(subchartValues, valuePath.RepositoryPath, repository+":"+patched.PatchedTag)
			continue
		}
		setNestedValue(subchartValues, valuePath.RepositoryPath, repository)
		setNestedValue(subchartValues, valuePath.TagPath, patched.PatchedTag)
	}
	if len(subchartValues) == 0 {
		return map[string]interface{}{}, nil
	}
	return map[string]interface{}{subchartName: subchartValues}, nil
}

// patchedChartVersion derives the version from everything that differs between
// wrappers of one chart, so equal versions mean equal wrappers.
func patchedChartVersion(original *Chart, repository string, mappings []ImageMapping, values map[string]interface{}) (string, error) {
	entries := make([]string, len(mappings))
	for i, mapping := range mappings {
		entries[i] = strings.Join([]string{mapping.OriginalRepo, mapping.OriginalTag, mapping.PatchedRepo, mapping.PatchedTag}, "\x00")
	}
	sort.Strings(entries)
	content, err := yaml.Marshal(values)
	if err != nil {
		return "", fmt.Errorf("marshal wrapper values: %w", err)
	}
	archive := sha256.Sum256(original.Archive)
	entries = append(entries, string(content), repository, hex.EncodeToString(archive[:]))
	sum := sha256.Sum256([]byte(strings.Join(entries, "\n")))
	return original.Metadata.Version + "-patched." + hex.EncodeToString(sum[:6]), nil
}

func sanitizeRepository(repository string) (string, error) {
	parsed, err := url.Parse(repository)
	if err != nil {
		return "", fmt.Errorf("invalid chart repository: %w", err)
	}
	if parsed.Scheme == "" {
		if strings.ContainsAny(repository, "@?#") {
			return "", fmt.Errorf("chart repository must be a URL when it contains credentials or query data")
		}
		return repository, nil
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String(), nil
}

func setNestedValue(m map[string]interface{}, path string, value interface{}) {
	keys := strings.Split(path, ".")
	for _, key := range keys[:len(keys)-1] {
		child, ok := m[key].(map[string]interface{})
		if !ok {
			child = make(map[string]interface{})
			m[key] = child
		}
		m = child
	}
	m[keys[len(keys)-1]] = value
}
