package helm

import (
	"sort"
	"strings"

	"github.com/distribution/reference"
)

// OverrideSpec defines a tag variant substitution for chart-discovered images.
// From and To are substrings of the image tag (e.g., From: "distroless-libc", To: "debian").
type OverrideSpec struct {
	From string
	To   string
}

// ApplyOverrides applies tag variant overrides to a list of chart-discovered images.
// The overrides map key is a repository, see MatchRepositoryPattern.
// Returns a new slice of the same length and order (input is not mutated).
func ApplyOverrides(images []ChartImage, overrides map[string]OverrideSpec) []ChartImage {
	if images == nil {
		return nil
	}
	result := make([]ChartImage, 0, len(images))
	for _, img := range images {
		override, found := matchOverride(img.Repository, overrides)
		if found {
			result = append(result, applyOverride(img, override))
		} else {
			result = append(result, img)
		}
	}
	return result
}

// CanonicalRepository returns the one spelling of a repository name, so that
// "nginx" and "docker.io/library/nginx" compare equal. A string that is not a
// valid name is returned unchanged.
func CanonicalRepository(repository string) string {
	named, err := reference.ParseNormalizedNamed(repository)
	if err != nil {
		return repository
	}
	return named.Name()
}

// MatchRepositoryPattern reports whether pattern names repository. A pattern
// without a registry also matches the same complete path in any registry:
// "timberio/vector" matches "ghcr.io/timberio/vector", but "nginx" does not
// match "quay.io/acme/nginx".
func MatchRepositoryPattern(repository, pattern string) bool {
	return sameRepository(repository, pattern) || samePathInOtherRegistry(repository, pattern)
}

func sameRepository(a, b string) bool {
	return CanonicalRepository(a) == CanonicalRepository(b)
}

func samePathInOtherRegistry(repository, pattern string) bool {
	if hasRegistry(pattern) {
		return false
	}
	named, err := reference.ParseNormalizedNamed(repository)
	return err == nil && reference.Path(named) == pattern
}

func hasRegistry(repository string) bool {
	first, _, found := strings.Cut(repository, "/")
	return found && (strings.ContainsAny(first, ".:") || first == "localhost")
}

// matchRepositoryKey finds the entry whose key names repository, preferring a
// key for exactly that repository over one written without a registry.
func matchRepositoryKey[V any](repository string, entries map[string]V) (V, bool) {
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, matches := range []func(string, string) bool{sameRepository, samePathInOtherRegistry} {
		for _, key := range keys {
			if matches(repository, key) {
				return entries[key], true
			}
		}
	}
	var none V
	return none, false
}

// matchOverride finds the override that applies to the given image repository.
func matchOverride(repository string, overrides map[string]OverrideSpec) (OverrideSpec, bool) {
	return matchRepositoryKey(repository, overrides)
}

// applyOverride performs the From/To substring replacement on the image tag.
// Only the first occurrence of From is replaced.
func applyOverride(img ChartImage, override OverrideSpec) ChartImage {
	return ChartImage{
		Repository: img.Repository,
		Tag:        strings.Replace(img.Tag, override.From, override.To, 1),
	}
}
