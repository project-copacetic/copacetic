package bulk

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/types"
)

func TestDiscoverExistingPatchTags(t *testing.T) {
	tests := []struct {
		name        string
		repo        string
		baseTag     string
		allTags     []string
		expected    []string
		expectError bool
	}{
		{
			name:     "no matching tags",
			repo:     "registry.io/nginx",
			baseTag:  "1.25.3-patched",
			allTags:  []string{"1.25.3", "1.25.2-patched", "latest"},
			expected: []string{},
		},
		{
			name:     "only base tag exists",
			repo:     "registry.io/nginx",
			baseTag:  "1.25.3-patched",
			allTags:  []string{"1.25.3", "1.25.3-patched", "latest"},
			expected: []string{"1.25.3-patched"},
		},
		{
			name:     "base tag and versioned tags",
			repo:     "registry.io/nginx",
			baseTag:  "1.25.3-patched",
			allTags:  []string{"1.25.3", "1.25.3-patched", "1.25.3-patched-1", "1.25.3-patched-2", "latest"},
			expected: []string{"1.25.3-patched", "1.25.3-patched-1", "1.25.3-patched-2"},
		},
		{
			name:     "only versioned tags (no base)",
			repo:     "registry.io/nginx",
			baseTag:  "1.25.3-patched",
			allTags:  []string{"1.25.3", "1.25.3-patched-1", "1.25.3-patched-3", "latest"},
			expected: []string{"1.25.3-patched-1", "1.25.3-patched-3"},
		},
		{
			name:     "tags sorted by version number",
			repo:     "registry.io/nginx",
			baseTag:  "1.25.3-patched",
			allTags:  []string{"1.25.3-patched-10", "1.25.3-patched-2", "1.25.3-patched-1", "1.25.3-patched"},
			expected: []string{"1.25.3-patched", "1.25.3-patched-1", "1.25.3-patched-2", "1.25.3-patched-10"},
		},
		{
			name:     "custom template with special chars",
			repo:     "registry.io/nginx",
			baseTag:  "1.25.3-fixed",
			allTags:  []string{"1.25.3-fixed", "1.25.3-fixed-1", "1.25.3-patched"},
			expected: []string{"1.25.3-fixed", "1.25.3-fixed-1"},
		},
		{
			name:     "signed suffixes are ignored",
			repo:     "registry.io/nginx",
			baseTag:  "1.25.3-patched",
			allTags:  []string{"1.25.3-patched", "1.25.3-patched--1", "1.25.3-patched-+1", "1.25.3-patched-1"},
			expected: []string{"1.25.3-patched", "1.25.3-patched-1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Mock listAllTags
			oldListAllTags := listAllTags
			defer func() { listAllTags = oldListAllTags }()
			listAllTags = func(repo name.Repository) ([]string, error) {
				return tt.allTags, nil
			}

			result, err := discoverExistingPatchTags(tt.repo, tt.baseTag, anyRevision)

			if tt.expectError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				if len(tt.expected) == 0 {
					assert.Empty(t, result.revisions)
				} else {
					assert.Equal(t, tt.expected, result.revisions)
				}
			}
		})
	}
}

func TestDiscoverExistingPatchTags_ArchSuffixesExcluded(t *testing.T) {
	tests := []struct {
		name     string
		baseTag  string
		allTags  []string
		expected []string
	}{
		{
			name:     "386 arch tag excluded (numeric arch collision)",
			baseTag:  "3.18.0-patched",
			allTags:  []string{"3.18.0-patched", "3.18.0-patched-386", "3.18.0-patched-amd64", "3.18.0-patched-arm64"},
			expected: []string{"3.18.0-patched"},
		},
		{
			name:     "versioned patch tag kept alongside arch tags",
			baseTag:  "3.18.0-patched",
			allTags:  []string{"3.18.0-patched", "3.18.0-patched-1", "3.18.0-patched-386", "3.18.0-patched-arm64"},
			expected: []string{"3.18.0-patched", "3.18.0-patched-1"},
		},
		{
			name:    "all known arch suffixes excluded",
			baseTag: "1.0.0-patched",
			allTags: []string{
				"1.0.0-patched",
				"1.0.0-patched-386",
				"1.0.0-patched-amd64",
				"1.0.0-patched-arm",
				"1.0.0-patched-arm-v5",
				"1.0.0-patched-arm-v6",
				"1.0.0-patched-arm-v7",
				"1.0.0-patched-arm64",
				"1.0.0-patched-arm64-v8",
				"1.0.0-patched-ppc64le",
				"1.0.0-patched-s390x",
				"1.0.0-patched-riscv64",
			},
			expected: []string{"1.0.0-patched"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldListAllTags := listAllTags
			defer func() { listAllTags = oldListAllTags }()
			listAllTags = func(repo name.Repository) ([]string, error) {
				return tt.allTags, nil
			}

			result, err := discoverExistingPatchTags("registry.io/alpine", tt.baseTag, anyRevision)
			require.NoError(t, err)
			if len(tt.expected) == 0 {
				assert.Empty(t, result.revisions)
			} else {
				assert.Equal(t, tt.expected, result.revisions)
			}
		})
	}
}

func TestIsArchSpecificTag(t *testing.T) {
	tests := []struct {
		tag      string
		baseTag  string
		expected bool
	}{
		{"3.18.0-patched-386", "3.18.0-patched", true},
		{"3.18.0-patched-amd64", "3.18.0-patched", true},
		{"3.18.0-patched-arm64", "3.18.0-patched", true},
		{"3.18.0-patched-arm", "3.18.0-patched", true},
		{"3.18.0-patched-arm-v7", "3.18.0-patched", true},
		{"3.18.0-patched-ppc64le", "3.18.0-patched", true},
		{"3.18.0-patched-s390x", "3.18.0-patched", true},
		{"3.18.0-patched-riscv64", "3.18.0-patched", true},
		// These are NOT arch tags — they should be treated as version tags
		{"3.18.0-patched-1", "3.18.0-patched", false},
		{"3.18.0-patched-10", "3.18.0-patched", false},
		{"3.18.0-patched", "3.18.0-patched", false},
		// Wrong base tag
		{"3.18.0-patched-386", "3.18.0-fixed", false},
	}

	for _, tt := range tests {
		t.Run(tt.tag+"_base_"+tt.baseTag, func(t *testing.T) {
			result := isArchSpecificTag(tt.tag, tt.baseTag)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestDiscoverExistingPatchTags_RegistryError(t *testing.T) {
	// A failed listing must not look like a repository without tags.
	oldListAllTags := listAllTags
	defer func() { listAllTags = oldListAllTags }()
	listAllTags = func(repo name.Repository) ([]string, error) {
		return nil, fmt.Errorf("registry auth failed")
	}

	_, err := discoverExistingPatchTags("registry.io/nginx", "1.25.3-patched", anyRevision)
	require.ErrorContains(t, err, "registry auth failed")

	// A repository that does not exist yet has no tags.
	listAllTags = func(name.Repository) ([]string, error) {
		return nil, fmt.Errorf("list tags: %w", &transport.Error{StatusCode: http.StatusNotFound})
	}
	result, err := discoverExistingPatchTags("registry.io/nginx", "1.25.3-patched", anyRevision)
	require.NoError(t, err)
	assert.Empty(t, result.revisions)
	assert.Equal(t, "1.25.3-patched", result.next)
}

func TestLatestPatchTag(t *testing.T) {
	tests := []struct {
		name     string
		tags     []string
		baseTag  string
		expected string
	}{
		{
			name:     "empty list",
			tags:     []string{},
			baseTag:  "1.25.3-patched",
			expected: "",
		},
		{
			name:     "single base tag",
			tags:     []string{"1.25.3-patched"},
			baseTag:  "1.25.3-patched",
			expected: "1.25.3-patched",
		},
		{
			name:     "multiple versioned tags",
			tags:     []string{"1.25.3-patched", "1.25.3-patched-1", "1.25.3-patched-2"},
			baseTag:  "1.25.3-patched",
			expected: "1.25.3-patched-2",
		},
		{
			name:     "only versioned tags",
			tags:     []string{"1.25.3-patched-1", "1.25.3-patched-5"},
			baseTag:  "1.25.3-patched",
			expected: "1.25.3-patched-5",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := latestPatchTag(tt.tags)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestNextPatchTag(t *testing.T) {
	tests := []struct {
		name         string
		baseTag      string
		existingTags []string
		otherTags    []string
		expected     string
	}{
		{
			name:         "skips an existing tag that is not a revision",
			baseTag:      "9.4",
			existingTags: []string{"9.4"},
			otherTags:    []string{"9.4-1", "9.4-1123"},
			expected:     "9.4-2",
		},
		{
			name:         "skips the 386 architecture suffix",
			baseTag:      "1.0-patched",
			existingTags: []string{"1.0-patched-385"},
			expected:     "1.0-patched-387",
		},
		{
			name:         "no existing tags",
			baseTag:      "1.25.3-patched",
			existingTags: []string{},
			expected:     "1.25.3-patched",
		},
		{
			name:         "only base tag exists",
			baseTag:      "1.25.3-patched",
			existingTags: []string{"1.25.3-patched"},
			expected:     "1.25.3-patched-1",
		},
		{
			name:         "base and version-1",
			baseTag:      "1.25.3-patched",
			existingTags: []string{"1.25.3-patched", "1.25.3-patched-1"},
			expected:     "1.25.3-patched-2",
		},
		{
			name:         "highest version is 3",
			baseTag:      "1.25.3-patched",
			existingTags: []string{"1.25.3-patched", "1.25.3-patched-1", "1.25.3-patched-3"},
			expected:     "1.25.3-patched-4",
		},
		{
			name:         "only versioned tags (no base)",
			baseTag:      "1.25.3-patched",
			existingTags: []string{"1.25.3-patched-2", "1.25.3-patched-5"},
			expected:     "1.25.3-patched-6",
		},
		{
			name:         "custom template",
			baseTag:      "1.25.3-fixed",
			existingTags: []string{"1.25.3-fixed", "1.25.3-fixed-1"},
			expected:     "1.25.3-fixed-2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := nextPatchTag(tt.baseTag, tt.existingTags, append(tt.existingTags, tt.otherTags...))
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestExtractVersionNumber(t *testing.T) {
	tests := []struct {
		tag      string
		baseTag  string
		expected int
	}{
		{"1.25.3-patched", "1.25.3-patched", 0},
		{"1.25.3-patched-1", "1.25.3-patched", 1},
		{"1.25.3-patched-10", "1.25.3-patched", 10},
		{"1.25.3-patched-100", "1.25.3-patched", 100},
		{"1.25.3-patched-386", "1.25.3-patched", 0},
		{"1.25.3-patched--1", "1.25.3-patched", 0},
		{"1.25.3-patched-+1", "1.25.3-patched", 0},
		{"invalid-tag", "1.25.3-patched", 0},
	}

	for _, tt := range tests {
		t.Run(tt.tag, func(t *testing.T) {
			result := extractVersionNumber(tt.tag, tt.baseTag)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestCheckReportForVulnerabilities(t *testing.T) {
	t.Run("function signature", func(t *testing.T) {
		// Verify the function is callable
		assert.NotNil(t, checkReportForVulnerabilities)
	})

	t.Run("finding without an allowed fix is not work", func(t *testing.T) {
		reportPath := filepath.Join(t.TempDir(), "report.json")
		trivyReport := `{"SchemaVersion": 2, "ArtifactName": "app:1.0-patched", "Results": [{"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg",
			"Vulnerabilities": [{"VulnerabilityID": "CVE-1", "PkgName": "flask", "InstalledVersion": "1.0.0", "FixedVersion": "2.0.0"}]}]}`
		require.NoError(t, os.WriteFile(reportPath, []byte(trivyReport), 0o600))

		for level, want := range map[string]bool{"patch": false, "major": true} {
			hasVulns, _, err := checkReportForVulnerabilities(reportPath, "trivy", "os,library", level)
			require.NoError(t, err)
			assert.Equal(t, want, hasVulns, level)
		}
	})

	t.Run("plugin report honors pkg-types", func(t *testing.T) {
		// A plugin report with only a library fix has nothing to patch under the default pkg-types "os".
		reportPath := filepath.Join(t.TempDir(), "report.json")
		report := `{
			"apiVersion": "v1alpha2",
			"metadata": {"os": {"type": "alpine", "version": "3.20.2"}, "config": {"arch": "amd64"}},
			"osupdates": [],
			"langupdates": [{"name": "urllib3", "installedVersion": "2.2.1", "fixedVersion": "2.2.2", "vulnerabilityID": "CVE-2024-37891", "type": "python-pkg", "class": "lang-pkgs"}]
		}`
		require.NoError(t, os.WriteFile(reportPath, []byte(report), 0o600))

		hasVulns, _, err := checkReportForVulnerabilities(reportPath, "native", "os", "")
		require.NoError(t, err)
		assert.False(t, hasVulns)

		hasVulns, _, err = checkReportForVulnerabilities(reportPath, "native", "os,library", "")
		require.NoError(t, err)
		assert.True(t, hasVulns)
	})
}

func TestBuildReportIndex(t *testing.T) {
	// Create a temporary directory for test reports
	tmpDir := t.TempDir()

	// Create test report files
	report1 := `{"ArtifactName": "alpine:3.14.0", "Results": []}`
	report2 := `{"ArtifactName": "registry.io/nginx:1.25.3-patched", "Results": []}`
	report3 := `{"ArtifactName": "quay.io/prometheus/alertmanager:v0.28.1", "Results": []}`
	escapedSlashReport := `{"ArtifactName":"quay.io\/prometheus\/node-exporter:v1.8.2","Results":[]}`
	lowerCamelReport := `{"artifactName":"example.com/team/app:v1.0.0","Results":[]}`
	invalidJSON := `{invalid json`
	noArtifact := `{"Results": []}`
	secondPlatform := `{"ArtifactName": "docker.io/library/alpine:3.14.0", "Results": []}`

	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "alpine-arm64.json"), []byte(secondPlatform), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "alpine.json"), []byte(report1), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "nginx.json"), []byte(report2), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "prometheus.json"), []byte(report3), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "escaped-slash.json"), []byte(escapedSlashReport), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "lower-camel.json"), []byte(lowerCamelReport), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "invalid.json"), []byte(invalidJSON), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "no-artifact.json"), []byte(noArtifact), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "not-json.txt"), []byte("text file"), 0o600))

	// Build the index
	idx, err := buildReportIndex(tmpDir)
	require.NoError(t, err)

	// Verify the index was built correctly
	assert.NotNil(t, idx)
	assert.NotNil(t, idx.refs)

	// Check that valid reports were indexed (5 valid reports)
	assert.Equal(t, 5, len(idx.refs), "Should index 5 valid reports")

	// Verify specific entries (normalized references)
	assert.Len(t, idx.refs["index.docker.io/library/alpine:3.14.0"], 2, "Should keep the reports of both platforms")

	_, found := idx.refs["registry.io/nginx:1.25.3-patched"]
	assert.True(t, found, "Should find nginx report")

	_, found = idx.refs["quay.io/prometheus/alertmanager:v0.28.1"]
	assert.True(t, found, "Should find prometheus report")

	_, found = idx.refs["quay.io/prometheus/node-exporter:v1.8.2"]
	assert.True(t, found, "Should find escaped slash report")

	_, found = idx.refs["example.com/team/app:v1.0.0"]
	assert.True(t, found, "Should find lower-camel ArtifactName report")

	// Verify invalid files were not indexed
	assert.Equal(t, 5, len(idx.refs), "Should only have 5 entries (invalid files skipped)")

	idx, err = buildReportIndex(filepath.Join(tmpDir, "nginx.json"))
	require.NoError(t, err)
	assert.Len(t, idx.refs, 1, "Should index a single report file")

	_, err = buildReportIndex(filepath.Join(tmpDir, "missing"))
	require.Error(t, err)
}

func TestExtractTopLevelStringFieldCompatibility(t *testing.T) {
	tests := []struct {
		name    string
		report  string
		want    string
		wantErr bool
	}{
		{name: "exact key", report: `{"ArtifactName":"a"}`, want: "a"},
		{name: "folded key", report: `{"artifactName":"a"}`, want: "a"},
		{name: "uppercase key", report: `{"ARTIFACTNAME":"a"}`, want: "a"},
		{name: "escaped folded key", report: `{"artifact\u004Eame":"a"}`, want: "a"},
		{name: "later folded key wins", report: `{"ArtifactName":"first","artifactname":"last"}`, want: "last"},
		{name: "later exact key wins", report: `{"artifactname":"first","ArtifactName":"last"}`, want: "last"},
		{name: "later null is ignored", report: `{"ArtifactName":"first","artifactname":null}`, want: "first"},
		{name: "earlier null is ignored", report: `{"artifactname":null,"ArtifactName":"last"}`, want: "last"},
		{name: "null only", report: `{"ArtifactName":null}`, want: ""},
		{name: "nested key is ignored", report: `{"value":{"ArtifactName":"nested"}}`, want: ""},
		{name: "number is rejected", report: `{"ArtifactName":1}`, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := extractTopLevelStringField([]byte(tt.report), "ArtifactName")
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestReportIndexLookup(t *testing.T) {
	tests := []struct {
		name        string
		indexRefs   map[string][]string
		lookupRef   string
		expectFound bool
		expectPath  string
	}{
		{
			name: "exact match",
			indexRefs: map[string][]string{
				"registry.io/nginx:1.25.3-patched": {"/tmp/reports/nginx.json"},
			},
			lookupRef:   "registry.io/nginx:1.25.3-patched",
			expectFound: true,
			expectPath:  "/tmp/reports/nginx.json",
		},
		{
			name: "short form lookup matches normalized docker.io",
			indexRefs: map[string][]string{
				"index.docker.io/library/nginx:1.25.3": {"/tmp/reports/nginx.json"},
			},
			lookupRef:   "nginx:1.25.3",
			expectFound: true,
			expectPath:  "/tmp/reports/nginx.json",
		},
		{
			name: "full docker.io matches short form",
			indexRefs: map[string][]string{
				"index.docker.io/library/nginx:1.25.3": {"/tmp/reports/nginx.json"},
			},
			lookupRef:   "docker.io/library/nginx:1.25.3",
			expectFound: true,
			expectPath:  "/tmp/reports/nginx.json",
		},
		{
			name: "custom registry exact match",
			indexRefs: map[string][]string{
				"quay.io/prometheus/alertmanager:v0.28.1": {"/tmp/reports/alertmanager.json"},
			},
			lookupRef:   "quay.io/prometheus/alertmanager:v0.28.1",
			expectFound: true,
			expectPath:  "/tmp/reports/alertmanager.json",
		},
		{
			name: "not found in index",
			indexRefs: map[string][]string{
				"registry.io/nginx:1.25.3-patched": {"/tmp/reports/nginx.json"},
			},
			lookupRef:   "registry.io/alpine:3.19",
			expectFound: false,
		},
		{
			name:        "nil index",
			indexRefs:   nil,
			lookupRef:   "nginx:1.25.3",
			expectFound: false,
		},
		{
			name:        "empty index",
			indexRefs:   map[string][]string{},
			lookupRef:   "nginx:1.25.3",
			expectFound: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var idx *reportIndex
			if tt.indexRefs != nil {
				idx = &reportIndex{refs: tt.indexRefs}
			}

			paths := idx.lookup(tt.lookupRef)

			assert.Equal(t, tt.expectFound, len(paths) > 0, "Found mismatch")
			if tt.expectFound {
				assert.Equal(t, []string{tt.expectPath}, paths, "Path mismatch")
			}
		})
	}
}

func TestEvaluatePatchAction(t *testing.T) {
	tests := []struct {
		name             string
		repo             string
		baseTag          string
		scanner          string
		reports          *reportIndex
		existingTags     []string
		reportResult     bool // true = has vulns, false = no vulns
		reportError      error
		expectedSkip     bool
		expectedReason   string
		expectedResolved string
	}{
		{
			name:             "no existing patched tags",
			repo:             "registry.io/nginx",
			baseTag:          "1.25.3-patched",
			scanner:          "trivy",
			reports:          &reportIndex{refs: map[string][]string{}},
			existingTags:     []string{},
			expectedSkip:     false,
			expectedResolved: "1.25.3-patched",
		},
		{
			name:    "existing tag, no vulnerabilities",
			repo:    "registry.io/nginx",
			baseTag: "1.25.3-patched",
			scanner: "trivy",
			reports: &reportIndex{refs: map[string][]string{
				"registry.io/nginx:1.25.3-patched": {"/tmp/reports/report1.json"},
			}},
			existingTags:     []string{"1.25.3-patched"},
			reportResult:     false, // no vulns
			expectedSkip:     true,
			expectedReason:   "no fixable vulnerabilities",
			expectedResolved: "1.25.3-patched",
		},
		{
			name:    "existing tag, has vulnerabilities",
			repo:    "registry.io/nginx",
			baseTag: "1.25.3-patched",
			scanner: "trivy",
			reports: &reportIndex{refs: map[string][]string{
				"registry.io/nginx:1.25.3-patched": {"/tmp/reports/report1.json"},
			}},
			existingTags:     []string{"1.25.3-patched"},
			reportResult:     true, // has vulns
			expectedSkip:     false,
			expectedResolved: "1.25.3-patched-1",
		},
		{
			name:    "existing tag, report parse error",
			repo:    "registry.io/nginx",
			baseTag: "1.25.3-patched",
			scanner: "trivy",
			reports: &reportIndex{refs: map[string][]string{
				"registry.io/nginx:1.25.3-patched": {"/tmp/reports/report1.json"},
			}},
			existingTags:     []string{"1.25.3-patched"},
			reportError:      fmt.Errorf("invalid JSON"),
			expectedSkip:     false,
			expectedResolved: "1.25.3-patched-1",
		},
		{
			name:             "existing tag, report not found in index",
			repo:             "registry.io/nginx",
			baseTag:          "1.25.3-patched",
			scanner:          "trivy",
			reports:          &reportIndex{refs: map[string][]string{}}, // empty index
			existingTags:     []string{"1.25.3-patched"},
			expectedSkip:     false,
			expectedResolved: "1.25.3-patched-1",
		},
		{
			name:             "no reports index provided",
			repo:             "registry.io/nginx",
			baseTag:          "1.25.3-patched",
			scanner:          "trivy",
			reports:          nil, // nil index
			existingTags:     []string{"1.25.3-patched"},
			expectedSkip:     false,
			expectedResolved: "1.25.3-patched-1",
		},
		{
			name:    "multiple existing versions, no vulnerabilities",
			repo:    "registry.io/nginx",
			baseTag: "1.25.3-patched",
			scanner: "trivy",
			reports: &reportIndex{refs: map[string][]string{
				"registry.io/nginx:1.25.3-patched-2": {"/tmp/reports/report1.json"},
			}},
			existingTags:     []string{"1.25.3-patched", "1.25.3-patched-1", "1.25.3-patched-2"},
			reportResult:     false,
			expectedSkip:     true,
			expectedReason:   "no fixable vulnerabilities",
			expectedResolved: "1.25.3-patched-2", // latest tag
		},
		{
			name:    "multiple existing versions, has vulnerabilities",
			repo:    "registry.io/nginx",
			baseTag: "1.25.3-patched",
			scanner: "trivy",
			reports: &reportIndex{refs: map[string][]string{
				"registry.io/nginx:1.25.3-patched-2": {"/tmp/reports/report1.json"},
			}},
			existingTags:     []string{"1.25.3-patched", "1.25.3-patched-1", "1.25.3-patched-2"},
			reportResult:     true,
			expectedSkip:     false,
			expectedResolved: "1.25.3-patched-3", // next version
		},
		{
			name:    "custom scanner supported",
			repo:    "registry.io/nginx",
			baseTag: "1.25.3-patched",
			scanner: "native",
			reports: &reportIndex{refs: map[string][]string{
				"registry.io/nginx:1.25.3-patched": {"/tmp/reports/report1.json"},
			}},
			existingTags:     []string{"1.25.3-patched"},
			reportResult:     false,
			expectedSkip:     true,
			expectedReason:   "no fixable vulnerabilities",
			expectedResolved: "1.25.3-patched",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Mock listAllTags
			oldListAllTags := listAllTags
			defer func() { listAllTags = oldListAllTags }()
			listAllTags = func(repo name.Repository) ([]string, error) {
				// Return the existing tags plus some unrelated tags
				allTags := append([]string{"latest", "1.25.2"}, tt.existingTags...)
				return allTags, nil
			}

			// Mock checkReportForVulnerabilities
			oldCheck := checkReportForVulnerabilities
			defer func() { checkReportForVulnerabilities = oldCheck }()
			checkCalled := false
			checkReportForVulnerabilities = func(reportPath, scanner, pkgTypes, libraryPatchLevel string) (bool, string, error) {
				checkCalled = true
				if tt.reportError != nil {
					return false, "", tt.reportError
				}
				return tt.reportResult, "linux/amd64", nil
			}

			existing, err := discoverExistingPatchTags(tt.repo, tt.baseTag, anyRevision)
			require.NoError(t, err)
			result := evaluatePatchAction(tt.repo, existing, tt.scanner, tt.reports, "os", "patch", func() (patchTargets, error) {
				return patchTargets{platforms: []ocispec.Platform{{OS: linuxOS, Architecture: "amd64"}}, single: true}, nil
			})

			assert.Equal(t, tt.expectedSkip, result.ShouldSkip, "ShouldSkip mismatch")
			assert.Equal(t, tt.expectedReason, result.Reason, "Reason mismatch")
			assert.Equal(t, tt.expectedResolved, result.ResolvedTag, "ResolvedTag mismatch")

			// Verify check was only called when expected
			if len(tt.existingTags) == 0 || tt.reports == nil {
				assert.False(t, checkCalled, "Report check should not have been called")
			} else {
				// Check was called only if report was found
				latestTag := latestPatchTag(tt.existingTags)
				imageRef := fmt.Sprintf("%s:%s", tt.repo, latestTag)
				assert.Equal(t, len(tt.reports.lookup(imageRef)) > 0, checkCalled, "Report check call mismatch")
			}
		})
	}
}

func TestSkipNeedsAReportOfEveryPatchedPlatform(t *testing.T) {
	dir := t.TempDir()
	report := func(name, metadata string, scannedOS ...string) string {
		results := `{"Class":"os-pkgs","Type":"debian"}`
		if len(scannedOS) > 0 {
			results = scannedOS[0]
		}
		path := filepath.Join(dir, name+".json")
		require.NoError(t, os.WriteFile(path, []byte(`{"SchemaVersion":2,"ArtifactName":"r.io/app:1-patched","Metadata":{`+metadata+`},"Results":[`+results+`]}`), 0o600))
		return path
	}
	const debian = `"OS":{"Family":"debian","Name":"12"},`
	amd64 := report("amd64", debian+`"ImageConfig":{"architecture":"amd64","os":"linux"}`)
	arm64 := report("arm64", debian+`"ImageConfig":{"architecture":"arm64","os":"linux"}`)
	windows := report("windows", `"ImageConfig":{"architecture":"amd64","os":"windows"}`)
	noOS := report("no-os", `"ImageConfig":{"architecture":"amd64","os":"linux"}`)
	windowsNoArch := report("windows-no-arch", `"ImageConfig":{"os":"windows"}`)
	windowsFamily := report("windows-family", `"OS":{"Family":"windows","Name":"10"}`)
	librariesOnly := report("libraries-only", debian+`"ImageConfig":{"architecture":"amd64","os":"linux"}`, `{"Class":"lang-pkgs","Type":"gobinary","Target":"app"}`)
	noPlatform := report("no-platform", `"OS":{"Family":"debian","Name":"12"}`)

	platform := func(os, arch string) types.PatchPlatform {
		return types.PatchPlatform{Platform: ocispec.Platform{OS: os, Architecture: arch}}
	}
	one := []types.PatchPlatform{platform("linux", "amd64")}
	two := []types.PatchPlatform{platform("linux", "amd64"), platform("linux", "arm64")}
	existing := existingPatchTags{revisions: []string{"1-patched"}, next: "1-patched-1"}
	for _, tt := range []struct {
		name     string
		image    []types.PatchPlatform // nil if they cannot be discovered
		reports  []string
		selected []string
		pkgTypes string
		want     bool
	}{
		{name: "single platform", image: one, reports: []string{amd64}, want: true},
		{name: "single platform, unnamed", image: one, reports: []string{noPlatform}, want: true},
		{name: "one of two without a selection", image: two, reports: []string{amd64}},
		{name: "one of two, unnamed", image: two, reports: []string{noPlatform}},
		{name: "both", image: two, reports: []string{amd64, arm64}, want: true},
		{name: "the selected one", image: two, reports: []string{amd64}, selected: []string{"linux/amd64"}, want: true},
		{
			name: "amd64 level selected", reports: []string{noPlatform}, selected: []string{"linux/amd64/v2"},
			image: []types.PatchPlatform{{Platform: ocispec.Platform{OS: "linux", Architecture: "amd64", Variant: "v2"}}},
		},
		{name: "unsupported platform selected", image: append([]types.PatchPlatform{platform("windows", "amd64")}, one...), reports: []string{amd64}, selected: []string{"linux/amd64", "windows/amd64"}},
		{name: "another than selected", image: two, reports: []string{amd64}, selected: []string{"linux/arm64/v8"}},
		{name: "one of two selected", image: two, reports: []string{amd64}, selected: []string{"linux/amd64", "linux/arm64"}},
		{name: "selected platform is missing", image: two, reports: []string{amd64}, selected: []string{"linux/s390x"}},
		{name: "preserved platforms need no report", image: append([]types.PatchPlatform{platform("windows", "amd64"), platform("linux", "mips64le")}, one...), reports: []string{amd64}, want: true},
		{name: "amd64 level", image: append([]types.PatchPlatform{{Platform: ocispec.Platform{OS: "linux", Architecture: "amd64", Variant: "v2"}}}, one...), reports: []string{amd64}},
		{name: "two OS versions of one platform", image: append([]types.PatchPlatform{{Platform: ocispec.Platform{OS: "linux", Architecture: "amd64", OSVersion: "2"}}}, one...), reports: []string{amd64}},
		{name: "Windows report", image: two, reports: []string{windows}, selected: []string{"linux/amd64"}, pkgTypes: "library"},
		{name: "Windows report without an architecture", image: one, reports: []string{windowsNoArch}, pkgTypes: "library"},
		{name: "Windows as the distribution", image: one, reports: []string{windowsFamily}, pkgTypes: "library"},
		{name: "OS packages not scanned", image: one, reports: []string{librariesOnly}},
		{name: "OS packages not scanned but not patched either", image: one, reports: []string{librariesOnly}, pkgTypes: "library", want: true},
		{name: "no OS packages examined", image: one, reports: []string{noOS}},
		{name: "language-only image", image: one, reports: []string{noOS}, pkgTypes: "os,library", want: true},
		{name: "unknown platforms", reports: []string{amd64}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			discover := discoverPlatforms
			t.Cleanup(func() { discoverPlatforms = discover })
			discoverPlatforms = func(context.Context, string) ([]types.PatchPlatform, error) {
				if tt.image == nil {
					return nil, errors.New("503 from registry")
				}
				return tt.image, nil
			}
			pkgTypes := tt.pkgTypes
			if pkgTypes == "" {
				pkgTypes = "os"
			}
			index := &reportIndex{refs: map[string][]string{"r.io/app:1-patched": tt.reports}}
			got := evaluatePatchAction("r.io/app", existing, "trivy", index, pkgTypes, "patch", func() (patchTargets, error) {
				return findPatchTargets(t.Context(), "r.io/app:1", tt.selected)
			})
			assert.Equal(t, tt.want, got.ShouldSkip)
		})
	}
}

// anyRevision takes every tag with a matching name for a patched image of the source.
func anyRevision(string) (bool, error) { return true, nil }
