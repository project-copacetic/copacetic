package langmgr

import (
	"context"
	"fmt"
	"go/version"
	"path"
	"slices"
	"strings"

	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/provenance"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// goBinaryTarget is one Go binary in the image, with the fixes that the findings
// about this binary ask for.
type goBinaryTarget struct {
	path      string
	info      *provenance.BinaryInfo
	synthetic bool // info is a guess, because the binary could not be inspected

	modules map[string]string // module path -> version to require
	stdlib  string            // oldest Go release with every requested fix, if any
	// requested are the findings that the binary is rebuilt for.
	requested unversioned.LangUpdatePackages

	rebuilt *provenance.BinaryInfo // what replaced the binary, once verified
	failure string                 // why it was not replaced
}

// goBinaryFix ties a report row to the binaries that must be rebuilt for it.
type goBinaryFix struct {
	update  unversioned.UpdatePackage
	targets []*goBinaryTarget
	skipped string // why no binary is rebuilt for this row
	// remaining is why the row stays unfixed in a further binary, if it does.
	remaining string
}

// absImagePath normalizes a path from a scanner report, which may lack the leading slash.
func absImagePath(p string) string {
	return path.Clean("/" + p)
}

// reportedGoBinaryPaths returns the distinct binary paths named by updates.
func reportedGoBinaryPaths(updates unversioned.LangUpdatePackages) []string {
	var paths []string
	for _, u := range updates {
		if u.PkgPath == "" {
			continue
		}
		if p := absImagePath(u.PkgPath); !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	return paths
}

// goModuleRequirement is the version to require for a fix. Versions are normalized
// the same way the in-image `go get` path normalizes them: a missing 'v' prefix is
// added and pre-modules major>=2 dependencies gain the +incompatible build tag,
// since the rebuild writes these values straight into go.mod requirements.
func goModuleRequirement(name, fixedVersion string) string {
	if !strings.HasPrefix(fixedVersion, "v") {
		fixedVersion = "v" + fixedVersion
	}
	return appendIncompatibleIfNeeded(name, fixedVersion)
}

// planGoBinaryFixes decides which binaries have to be rebuilt with which versions.
// A row with a path concerns that binary only. A row without one concerns every
// binary that contains the reported module at the reported version.
func planGoBinaryFixes(updates unversioned.LangUpdatePackages, targets []*goBinaryTarget, toolchainPatchLevel string) []*goBinaryFix {
	fixes := make([]*goBinaryFix, 0, len(updates))
	for _, u := range updates {
		fix := &goBinaryFix{update: u, skipped: "no Go binary in the image contains the reported version"}
		fixes = append(fixes, fix)

		// k8s.io/kubernetes has hundreds of replace directives and requires
		// careful version coordination - skip for now
		if strings.HasPrefix(u.Name, "k8s.io/kubernetes") {
			fix.skipped = "k8s.io/kubernetes requires careful version coordination and is not updated"
			continue
		}

		found := false
		for _, t := range targets {
			if u.PkgPath != "" && t.path != absImagePath(u.PkgPath) {
				continue
			}
			found = true
			applies, why := t.accepts(&u, toolchainPatchLevel)
			if applies {
				fix.targets = append(fix.targets, t)
			} else if why != "" {
				fix.skipped = why
				if u.PkgPath == "" && t.vulnerableTo(&u) {
					fix.remaining = why
				}
			}
		}
		if !found && u.PkgPath != "" {
			fix.skipped = "the reported file was not found or is not a readable Go binary"
		}
		if len(fix.targets) > 0 {
			fix.skipped = ""
		}
		for _, t := range fix.targets {
			t.request(&u)
		}
	}
	return fixes
}

// accepts reports whether rebuilding t can apply u, and if not, why.
func (t *goBinaryTarget) accepts(u *unversioned.UpdatePackage, toolchainPatchLevel string) (bool, string) {
	if u.Name == goStdlibPackage {
		current, fixed := provenance.ParseGoRelease(t.info.GoVersion), provenance.ParseGoRelease(u.FixedVersion)
		installed := provenance.ParseGoRelease(u.InstalledVersion)
		switch {
		case u.PkgPath == "" && installed != "" && current != installed:
			return false, ""
		case current == "" && u.PkgPath == "":
			return false, fmt.Sprintf("the Go version %q of %s is unknown", t.info.GoVersion, t.path)
		case current == "":
			// Nothing shows that the fix is in, so rebuild and check the result.
			return true, ""
		case version.Compare(current, fixed) >= 0:
			return false, fmt.Sprintf("%s is already built with %s", t.path, current)
		case toolchainPatchLevel == utils.PatchTypePatch && version.Lang(current) != version.Lang(fixed):
			return false, fmt.Sprintf("the fix needs %s, outside the minor version of %s; use --toolchain-patch-level=minor", fixed, current)
		}
		return true, ""
	}

	current, linked := t.info.Dependencies[u.Name]
	if other, replaced := t.info.Replaced[u.Name]; replaced && !linked {
		return false, fmt.Sprintf("%s has %s in place of the module, whose version is unknown", t.path, other)
	}
	mainModule := t.info.MainModule()
	// A module below the main module's path can be a dependency of its own.
	if mainModule != "" && !linked && (u.Name == mainModule || strings.HasPrefix(u.Name, mainModule+"/")) {
		return false, "the main module of the binary itself cannot be updated"
	}
	if t.synthetic {
		return true, ""
	}
	switch {
	case !linked:
		return false, fmt.Sprintf("%s does not contain the module", t.path)
	case u.PkgPath == "" && u.InstalledVersion != "" && normalizeGoVersion(current) != normalizeGoVersion(u.InstalledVersion):
		return false, ""
	case semver.IsValid(current) && !isLessThanGoVersion(current, u.FixedVersion):
		return false, fmt.Sprintf("%s already contains %s", t.path, current)
	}
	return true, ""
}

// vulnerableTo reports whether t, for which accepts gave a reason not to apply u, has
// or may have the vulnerable version.
func (t *goBinaryTarget) vulnerableTo(u *unversioned.UpdatePackage) bool {
	if u.Name == goStdlibPackage {
		current := provenance.ParseGoRelease(t.info.GoVersion)
		return current == "" || version.Compare(current, provenance.ParseGoRelease(u.FixedVersion)) < 0 || !satisfiesAdvisory(u, strings.TrimPrefix(current, "go"))
	}
	built, linked := t.info.Dependencies[u.Name]
	if !linked {
		// The code of a replacement can be a copy of the vulnerable version.
		if _, replaced := t.info.Replaced[u.Name]; replaced {
			return true
		}
		if u.Name != t.info.MainModule() {
			return false
		}
		_, built, _ = strings.Cut(t.info.Main, "@")
	}
	// A local build has no version, such as "(devel)".
	if !semver.IsValid(built) {
		return true
	}
	return (isLessThanGoVersion(built, u.FixedVersion) || !satisfiesAdvisory(u, built)) &&
		(u.InstalledVersion == "" || normalizeGoVersion(built) == normalizeGoVersion(u.InstalledVersion))
}

// normalizeGoVersion makes module versions from different sources comparable as strings.
func normalizeGoVersion(v string) string {
	return strings.TrimSuffix("v"+strings.TrimPrefix(v, "v"), "+incompatible")
}

// request adds u to what t is rebuilt with, keeping the highest version per module.
func (t *goBinaryTarget) request(u *unversioned.UpdatePackage) {
	t.requested = append(t.requested, *u)
	if u.Name == goStdlibPackage {
		if fixed := provenance.ParseGoRelease(u.FixedVersion); t.stdlib == "" || version.Compare(t.stdlib, fixed) < 0 {
			t.stdlib = fixed
		}
		return
	}
	required := goModuleRequirement(u.Name, u.FixedVersion)
	if existing, ok := t.modules[u.Name]; !ok || isLessThanGoVersion(existing, required) {
		t.modules[u.Name] = required
	}
}

// observed returns the version of the reported package in the rebuilt binary and
// whether it fixes u.
func (t *goBinaryTarget) observed(u *unversioned.UpdatePackage) (string, bool) {
	if u.Name == goStdlibPackage {
		current, fixed := provenance.ParseGoRelease(t.rebuilt.GoVersion), provenance.ParseGoRelease(u.FixedVersion)
		seen := strings.TrimPrefix(current, "go")
		return seen, current != "" && fixed != "" && version.Compare(current, fixed) >= 0 && satisfiesAdvisory(u, seen)
	}
	current := t.rebuilt.Dependencies[u.Name]
	return current, semver.IsValid(current) && !isLessThanGoVersion(current, u.FixedVersion) && satisfiesAdvisory(u, current)
}

// appliesAnyFix reports whether the rebuilt binary has at least one requested fix.
func (t *goBinaryTarget) appliesAnyFix() bool {
	return slices.ContainsFunc(t.requested, func(u unversioned.UpdatePackage) bool {
		_, ok := t.observed(&u)
		return ok
	})
}

// recordGoBinaryFixes turns the state of the targets into an outcome per report
// row. A row that concerns several binaries is fixed only if all of them are.
func (gm *golangManager) recordGoBinaryFixes(fixes []*goBinaryFix) {
	// One binary can have many findings in a package. Log each reason once.
	logged := make(map[string]bool)
	warn := func(msg string) {
		if !logged[msg] {
			logged[msg] = true
			log.Warn(msg)
		}
	}
	for _, fix := range fixes {
		u := &fix.update
		if len(fix.targets) == 0 {
			warn(fmt.Sprintf("Skipping %s for %q: %s", u.Name, u.PkgPath, fix.skipped))
			gm.recordOutcome(u, "", unversioned.TargetStatusSkipped, fix.skipped)
			continue
		}
		var versions []string
		reason := ""
		for _, t := range fix.targets {
			if t.rebuilt == nil {
				reason = fmt.Sprintf("%s: %s", t.path, t.failure)
				break
			}
			seen, ok := t.observed(u)
			if !ok {
				reason = fmt.Sprintf("rebuilt %s has version %q, not the fix", t.path, seen)
				break
			}
			versions = append(versions, seen)
		}
		if reason == "" && fix.remaining != "" {
			reason = "another binary still has it: " + fix.remaining
		}
		if reason != "" {
			warn(fmt.Sprintf("%s was not fixed: %s", u.Name, reason))
			gm.recordOutcome(u, "", unversioned.TargetStatusFailed, reason)
			continue
		}
		gm.recordOutcome(u, weakestGoVersion(u, versions), unversioned.TargetStatusVerified, "")
	}
}

// buildSyntheticBinaryInfo describes the reported binaries from the report and
// --go-vcs-url alone, for when none of them could be inspected. updates are the ones
// to apply. reported can have further findings, which still tell the Go version that
// a binary was built with.
func buildSyntheticBinaryInfo(updates, reported unversioned.LangUpdatePackages, goVCSURL string) []*provenance.BinaryInfo {
	// Derive module path from VCS URL (e.g., "https://github.com/org/repo@ref" -> "github.com/org/repo")
	modulePath := ""
	if i := strings.LastIndex(goVCSURL, "@"); i > 0 {
		modulePath = strings.TrimPrefix(goVCSURL[:i], "https://")
	}

	var binaries []*provenance.BinaryInfo
	for _, p := range reportedGoBinaryPaths(updates) {
		goVersion := ""
		for _, u := range reported {
			if u.Type == utils.GoBinary && u.Name == goStdlibPackage && u.InstalledVersion != "" && u.PkgPath != "" && absImagePath(u.PkgPath) == p {
				goVersion = strings.TrimPrefix(strings.TrimPrefix(u.InstalledVersion, "go"), "v")
				break
			}
		}
		log.Infof("  Synthetic binary: %s (module: %s)", p, modulePath)
		binaries = append(binaries, &provenance.BinaryInfo{
			Path:          p,
			GoVersion:     goVersion,
			ModulePath:    modulePath,
			Dependencies:  make(map[string]string),
			BuildSettings: map[string]string{"CGO_ENABLED": "0"},
			VCS:           make(map[string]string),
			FileMode:      "0755",
			FileOwner:     "0:0",
		})
	}
	return binaries
}

// goSourceHints are statements about the image that may say where the source of a
// binary is. They describe the image's main program, not every binary in it.
type goSourceHints struct {
	vcsURL      string            // --go-vcs-url
	labels      map[string]string // image labels
	sourceLabel string            // the source label, if on a trusted host
	imageRef    string            // its tag may be the source's tag
}

// goSourceResolver decides which source hints belong to which binary.
type goSourceResolver struct {
	hints    goSourceHints
	binaries []*provenance.BinaryInfo // every Go binary found in the image
	reported []string                 // the paths of every Go binary that the report names
	// declaredModule returns the module path in the go.mod at the root of a source
	// repository, or "".
	declaredModule func(repoURL, ref string) string
}

func sameRepo(a, b string) bool {
	norm := func(s string) string {
		return strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git"))
	}
	return a != "" && norm(a) == norm(b)
}

// identifies reports whether the repository at ref is the source of b according to
// b's own module path.
func (r *goSourceResolver) identifies(b *provenance.BinaryInfo, repoURL, ref string) bool {
	if sameRepo(b.SourceRepo(), repoURL) {
		return true
	}
	// Forks and vanity import paths live in a repository that the module path does
	// not name, but the module there still has that path.
	mainModule := b.MainModule()
	return mainModule != "" && r.declaredModule(repoURL, ref) == mainModule
}

// missesReported reports whether a Go binary that the report names could not be
// inspected. A hint can be about that one.
func (r *goSourceResolver) missesReported() bool {
	return slices.ContainsFunc(r.reported, func(reported string) bool {
		return !slices.ContainsFunc(r.binaries, func(b *provenance.BinaryInfo) bool { return absImagePath(b.Path) == reported })
	})
}

// belongs reports whether a repository hint is about b. A binary that does not say
// which module it is gets the hint only if nothing else can be meant.
func (r *goSourceResolver) belongs(b *provenance.BinaryInfo, repoURL, ref string) bool {
	if b.MainModule() != "" {
		return r.identifies(b, repoURL, ref)
	}
	if r.missesReported() {
		return false
	}
	for _, other := range r.binaries {
		if other.Path != b.Path && (other.MainModule() == "" || r.identifies(other, repoURL, ref)) {
			return false
		}
	}
	return true
}

// sameSource reports whether two binaries are built from the same repository.
func sameSource(a, b *provenance.BinaryInfo) bool {
	return (a.MainModule() != "" && a.MainModule() == b.MainModule()) || sameRepo(a.SourceRepo(), b.SourceRepo())
}

// tagContradicts reports whether the image tag names another release than the one
// that b records for itself.
func (r *goSourceResolver) tagContradicts(b *provenance.BinaryInfo) bool {
	tag := normalizeGoVersion(imageTag(r.hints.imageRef))
	_, release, _ := strings.Cut(b.Main, "@")
	return semver.IsValid(release) && !module.IsPseudoVersion(release) && semver.IsValid(tag) && tag != normalizeGoVersion(release)
}

// tagBelongs reports whether the image tag, and labels that name no repository, can
// be about b. They describe one program: the only one in the image, or else the one
// that the image is named after.
func (r *goSourceResolver) tagBelongs(b *provenance.BinaryInfo) bool {
	if r.tagContradicts(b) {
		return false
	}
	alone := !r.missesReported() && !slices.ContainsFunc(r.binaries, func(other *provenance.BinaryInfo) bool {
		return other.Path != b.Path && !sameSource(b, other)
	})
	imageName, _, _ := strings.Cut(path.Base(r.hints.imageRef), "@")
	imageName, _, _ = strings.Cut(imageName, ":")
	return alone || imageName != "" &&
		(strings.EqualFold(imageName, path.Base(b.SourceRepo())) || strings.EqualFold(imageName, path.Base(b.Path)))
}

// hintsFor returns the hints that may be used for b.
func (r *goSourceResolver) hintsFor(b *provenance.BinaryInfo) goSourceHints {
	var out goSourceHints
	if repoURL, ref, err := provenance.ParseGoVCSURL(r.hints.vcsURL); err == nil {
		if r.belongs(b, repoURL, ref) {
			out.vcsURL = r.hints.vcsURL
		} else {
			log.Infof("Not using --go-vcs-url for %s (module %q): it is not the source of that binary", b.Path, b.MainModule())
		}
	}

	if r.hints.sourceLabel != "" {
		ref := b.VCS["vcs.revision"]
		if ref == "" {
			ref = r.hints.labels[ociAnnotationRevision]
		}
		if ref == "" {
			ref = imageTag(r.hints.imageRef)
		}
		// A commit in the binary itself decides. The labels and tag describe the image.
		contradicted := b.VCS["vcs.revision"] == "" && r.tagContradicts(b)
		if !contradicted && r.belongs(b, r.hints.sourceLabel, ref) {
			out.labels, out.sourceLabel, out.imageRef = r.hints.labels, r.hints.sourceLabel, r.hints.imageRef
		}
	} else if r.tagBelongs(b) {
		out.labels, out.imageRef = r.hints.labels, r.hints.imageRef
	}
	return out
}

// imageTag returns the tag of an image reference, or "".
func imageTag(ref string) string {
	ref, _, _ = strings.Cut(ref, "@")
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[i+1:]
	}
	return ""
}

// readDeclaredModule returns a goSourceResolver.declaredModule that reads the
// repository through BuildKit, once per ref.
func (gm *golangManager) readDeclaredModule(ctx context.Context) func(string, string) string {
	known := make(map[string]string)
	return func(repoURL, ref string) string {
		key := repoURL + "#" + ref
		if declared, ok := known[key]; ok {
			return declared
		}
		declared := ""
		if source, err := provenance.SourceState(repoURL, ref); err != nil || ref == "" {
			log.Debugf("Cannot read the module path of %s: %v", key, err)
		} else if data, err := buildkit.ExtractFileFromState(ctx, gm.config.Client, &source, "go.mod"); err != nil {
			log.Debugf("Cannot read go.mod of %s: %v", key, err)
		} else {
			declared = modfile.ModulePath(data)
		}
		known[key] = declared
		return declared
	}
}

// allReportedGoBinaryPaths returns the paths of all Go binaries that the report names, also
// those without an update that can be applied. A source hint can be about any of them.
func (gm *golangManager) allReportedGoBinaryPaths() []string {
	return reportedGoBinaryPaths(slices.DeleteFunc(slices.Clone(gm.reported), func(u unversioned.UpdatePackage) bool {
		return u.Type != utils.GoBinary
	}))
}

// patchGoBinaries rebuilds the binaries that updates are about and records an
// outcome for each update. A binary that cannot be rebuilt stays as it is and does
// not affect the others; the error is non-nil only if no binary was replaced.
func (gm *golangManager) patchGoBinaries(
	ctx context.Context,
	currentState *llb.State,
	updates unversioned.LangUpdatePackages,
) (*llb.State, error) {
	if gm.goVCSURL != "" {
		if _, _, err := provenance.ParseGoVCSURL(gm.goVCSURL); err != nil {
			return currentState, fmt.Errorf("invalid --go-vcs-url: %w", err)
		}
	}

	detector := provenance.NewDetector()
	binaries, detectErr := detector.DetectGoBinaries(ctx, gm.config.Client, currentState, gm.config.Platform, gm.allReportedGoBinaryPaths())
	if detectErr != nil {
		log.Warnf("Go binary detection failed: %v", detectErr)
	}

	// Fallback: when nothing can be inspected but --go-vcs-url is provided, describe
	// the reported binaries from the report (PkgPath field).
	synthetic := len(binaries) == 0 && gm.goVCSURL != ""
	if synthetic {
		log.Info("No Go binary could be inspected, falling back to the report and --go-vcs-url")
		binaries = buildSyntheticBinaryInfo(updates, gm.reported, gm.goVCSURL)
	}

	targets := make([]*goBinaryTarget, 0, len(binaries))
	for _, b := range binaries {
		targets = append(targets, &goBinaryTarget{path: b.Path, info: b, synthetic: synthetic, modules: make(map[string]string)})
	}
	fixes := planGoBinaryFixes(updates, targets, gm.toolchainPatchLevel)

	resolver := &goSourceResolver{
		hints: goSourceHints{
			vcsURL:   gm.goVCSURL,
			labels:   gm.config.ImageLabels,
			imageRef: gm.imageRef,
		},
		binaries:       binaries,
		reported:       gm.allReportedGoBinaryPaths(),
		declaredModule: gm.readDeclaredModule(ctx),
	}
	if label := extractOCISourceLabel(gm.config); label != "" {
		if _, err := provenance.SourceState(label, ""); err == nil {
			resolver.hints.sourceLabel = label
		}
	}

	state := currentState
	rebuilt := 0
	var failures []rebuildFailure
	for _, t := range targets {
		if len(t.modules) == 0 && t.stdlib == "" {
			log.Debugf("No applicable updates for binary %s, leaving it as it is", t.path)
			continue
		}
		newState, err := gm.rebuildGoBinary(ctx, state, t, resolver)
		if err != nil {
			log.Warnf("Failed to rebuild %s, leaving it as it is: %v", t.path, err)
			t.failure = err.Error()
			failures = append(failures, rebuildFailure{binaryPath: t.path, reason: t.failure})
			continue
		}
		state = newState
		rebuilt++
	}
	gm.recordGoBinaryFixes(fixes)

	if rebuilt > 0 {
		log.Infof("Rebuilt %d Go binaries, failed to rebuild %d", rebuilt, len(failures))
		return state, nil
	}
	if detectErr != nil {
		return currentState, fmt.Errorf("binary detection failed: %w", detectErr)
	}
	if len(failures) == 0 {
		for _, fix := range fixes {
			failures = append(failures, rebuildFailure{binaryPath: fix.update.PkgPath, reason: fix.update.Name + ": " + fix.skipped})
		}
	}
	return currentState, fmt.Errorf("no binaries were successfully rebuilt: %v", failures)
}

// rebuildGoBinary rebuilds the binary of t and returns state with the binary
// replaced, after checking that the new binary is the same program with the fixes in.
func (gm *golangManager) rebuildGoBinary(ctx context.Context, state *llb.State, t *goBinaryTarget, resolver *goSourceResolver) (*llb.State, error) {
	var hints goSourceHints
	if t.synthetic {
		// The module path of a synthetic binary was taken from --go-vcs-url, so it
		// cannot show that the URL is about this binary.
		if len(resolver.reported) > 1 {
			return nil, fmt.Errorf("--go-vcs-url cannot be tied to one of the %d binaries that could not be inspected", len(resolver.reported))
		}
		hints = resolver.hints
	} else {
		hints = resolver.hintsFor(t.info)
	}

	buildInfo := t.buildInfo(&hints)
	if buildInfo == nil {
		return nil, fmt.Errorf("no build info")
	}
	if hints.vcsURL == "" && hints.imageRef == "" && (buildInfo.BuildArgs["_sourceCommit"] == "" || buildInfo.BuildArgs["_sourceRepo"] == "") {
		return nil, fmt.Errorf("no source can be tied to the binary (module %q): it records no commit of a known repository, "+
			"and --go-vcs-url, image labels and image tag are absent or about another program", t.info.MainModule())
	}
	if len(t.info.BuildSettings) == 0 {
		log.Warnf("Binary %s does not record its build settings; the rebuild uses defaults", t.path)
	}
	for name, v := range t.modules {
		log.Debugf("  Will update %s to %s in %s", name, v, t.path)
	}

	newState, result, err := provenance.NewRebuilder().RebuildBinary(&provenance.RebuildContext{
		Strategy:            provenance.RebuildStrategyHeuristic,
		BuildInfo:           buildInfo,
		BinaryInfo:          []*provenance.BinaryInfo{t.info},
		ImageLabels:         hints.labels,
		ImageRef:            hints.imageRef,
		GoVCSURL:            hints.vcsURL,
		ImageSourceLabel:    hints.sourceLabel,
		ToolchainPatchLevel: gm.toolchainPatchLevel,
		UnknownMainPackage:  t.synthetic || !t.info.NamesMainPackage(),
	}, t.modules, gm.config.Platform, state, t.path)
	if err != nil {
		return nil, err
	}

	// RebuildBinary only constructs the LLB graph. Reading the result runs the build.
	data, err := buildkit.ExtractFileFromState(ctx, gm.config.Client, result.BuildState, provenance.RebuiltInfoFile)
	if err != nil {
		if gm.toolchainPatchLevel == utils.PatchTypePatch {
			err = fmt.Errorf("%w (if the build log says that a module requires a newer Go, use --toolchain-patch-level=minor)", err)
		}
		return nil, fmt.Errorf("build execution failed: %w", err)
	}
	if err := t.acceptRebuilt(data); err != nil {
		return nil, err
	}

	def, err := newState.Marshal(ctx)
	if err == nil {
		_, err = gm.config.Client.Solve(ctx, gwclient.SolveRequest{Definition: def.ToPB(), Evaluate: true})
	}
	if err != nil {
		t.rebuilt = nil
		return nil, fmt.Errorf("replacing the binary failed: %w", err)
	}
	return &newState, nil
}

// buildInfo describes how to rebuild t, with the source that hints name for it.
func (t *goBinaryTarget) buildInfo(hints *goSourceHints) *provenance.BuildInfo {
	info := provenance.NewDetector().ConvertBinaryInfoToBuildInfoWithLabels(t.info, hints.labels)
	if info != nil && hints.sourceLabel != "" {
		// A fork can keep the module path of its upstream repository.
		info.BuildArgs["_sourceRepo"] = hints.sourceLabel
	}
	return info
}

// acceptRebuilt checks the build information of the new binary and stores it in t.
func (t *goBinaryTarget) acceptRebuilt(data []byte) error {
	info, err := provenance.ParseRebuiltInfo(data)
	if err != nil {
		return err
	}
	if !t.synthetic {
		if err := provenance.VerifyReplacement(t.info, info); err != nil {
			return err
		}
	}
	t.rebuilt = info
	if !t.appliesAnyFix() {
		t.rebuilt = nil
		return fmt.Errorf("the rebuilt binary has none of the requested fixes")
	}
	if before, after := provenance.ParseGoRelease(t.info.GoVersion), provenance.ParseGoRelease(info.GoVersion); before != "" && before != after {
		log.Warnf("Binary %s was built with %s and is now built with %s", t.path, before, after)
	}
	return nil
}
