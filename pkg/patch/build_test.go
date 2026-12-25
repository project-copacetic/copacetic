package patch

import (
	"io"
	"strings"
	"testing"

	"github.com/moby/buildkit/client"
	sourcepolicy "github.com/moby/buildkit/sourcepolicy/pb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestValidateSourcePolicy tests the validateSourcePolicy function.
func TestValidateSourcePolicy(t *testing.T) {
	testCases := []struct {
		name        string
		policy      *sourcepolicy.Policy
		wantErr     bool
		errContains string
	}{
		{
			name:    "nil policy",
			policy:  nil,
			wantErr: false,
		},
		{
			name: "empty rules",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{},
			},
			wantErr: false,
		},
		{
			name: "supported identifier - ubuntu",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "docker.io/library/ubuntu:20.04",
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "supported identifier - alpine",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "docker.io/library/alpine:3.14",
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "supported identifier - centos",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "docker.io/library/centos:7",
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "unsupported identifier - redhat",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "registry.redhat.io/rhel8/rhel:latest",
						},
					},
				},
			},
			wantErr:     true,
			errContains: "RedHat is not supported via source policies",
		},
		{
			name: "unsupported identifier - rockylinux",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "docker.io/library/rockylinux:8",
						},
					},
				},
			},
			wantErr:     true,
			errContains: "RockyLinux is not supported via source policies",
		},
		{
			name: "unsupported identifier - alma",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "docker.io/library/almalinux:8",
						},
					},
				},
			},
			wantErr:     true,
			errContains: "AlmaLinux is not supported via source policies",
		},
		{
			name: "case sensitive - REDHAT (should not match)",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "docker.io/REDHAT/rhel:8",
						},
					},
				},
			},
			wantErr: false, // repository names are lowercase, so "REDHAT" is not one
		},
		{
			name: "partial match - contains redhat in path",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "quay.io/redhat/some-image:latest",
						},
					},
				},
			},
			wantErr:     true,
			errContains: "RedHat is not supported via source policies",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSourcePolicy(tc.policy)

			if tc.wantErr {
				assert.Error(t, err)
				if tc.errContains != "" {
					assert.Contains(t, err.Error(), tc.errContains)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestValidateSourcePolicyMatchesRepository(t *testing.T) {
	const mariner = "docker-image://ghcr.io/project-copacetic/copacetic/cbl-mariner/base/core:2.0"
	tests := []struct {
		name     string
		selector string
		update   string
		wantErr  string
	}{
		{"distro name inside another word", mariner, "docker-image://docker.io/palmaria/base:1", ""},
		{"distro name inside a registry", mariner, "docker-image://almalinux.example.com/tools/base:1", ""},
		{"distro name in a tag", mariner, "docker-image://registry.example.com:5000/tools/base:almalinux-9", ""},
		{"digest reference", mariner, "docker-image://docker.io/library/almalinux@sha256:" + strings.Repeat("a", 64), "AlmaLinux is not supported"},
		{"short reference", mariner, "docker-image://almalinux:9", "AlmaLinux is not supported"},
		{"organization", mariner, "docker-image://quay.io/almalinuxorg/9-base:9", "AlmaLinux is not supported"},
		{"mirror", mariner, "docker-image://registry.example.com:5000/mirror/rockylinux:9", "RockyLinux is not supported"},
		{"Red Hat registry", mariner, "docker-image://registry.access.redhat.com/ubi9/ubi:latest", "RedHat is not supported"},
		{"Red Hat registry with a port", mariner, "docker-image://registry.access.redhat.com:443/ubi9/ubi:latest", "RedHat is not supported"},
		{"source that is no image", "https://example.com/source.tar", "https://mirror.example/redhat/source.tar", ""},
		{"same distro", "docker-image://docker.io/library/almalinux:9", "docker-image://registry.example.com/almalinux:9", ""},
		{"one unsupported distro for another", "docker-image://docker.io/library/almalinux:9", "docker-image://docker.io/library/rockylinux:9", "RockyLinux is not supported"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateSourcePolicy(&sourcepolicy.Policy{Rules: []*sourcepolicy.Rule{
				nil,
				{Selector: &sourcepolicy.Selector{Identifier: "docker-image://denied.example/app"}},
				{Updates: &sourcepolicy.Update{Identifier: "docker-image://docker.io/library/debian:12"}},
				{
					Selector: &sourcepolicy.Selector{Identifier: tt.selector},
					Updates:  &sourcepolicy.Update{Identifier: tt.update},
				},
			}})
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.wantErr)
			}
		})
	}
}

// TestRewriteVersionAnnotation pins down the version-rewrite contract used by
// both the single-platform exporter (createBuildConfig) and the multi-platform
// index assembly (createMultiPlatformManifest). The two paths must agree so
// that copa patch produces consistent metadata regardless of input topology.
func TestRewriteVersionAnnotation(t *testing.T) {
	tests := []struct {
		name            string
		originalVersion string
		patchedTag      string
		want            string
	}{
		{
			name:            "patched tag contains original version",
			originalVersion: "1.0.0",
			patchedTag:      "1.0.0-patched",
			want:            "1.0.0-patched",
		},
		{
			name:            "patched tag does not contain original version",
			originalVersion: "1.0.0",
			patchedTag:      "patched",
			want:            "1.0.0-patched",
		},
		{
			name:            "coincidental substring is not a version component",
			originalVersion: "1.0.0",
			patchedTag:      "11.0.0-patched",
			want:            "1.0.0-11.0.0-patched",
		},
		{
			name:            "version component may appear after a separator",
			originalVersion: "1.0.0",
			patchedTag:      "release-1.0.0-patched",
			want:            "release-1.0.0-patched",
		},
		{
			name:            "v-prefixed version is a complete component",
			originalVersion: "1.0.0",
			patchedTag:      "v1.0.0-patched",
			want:            "v1.0.0-patched",
		},
		{
			name:            "v-prefixed version after separator is a complete component",
			originalVersion: "1.0.0",
			patchedTag:      "release-v1.0.0-patched",
			want:            "release-v1.0.0-patched",
		},
		{
			name:       "empty original version remains empty",
			patchedTag: "patched",
			want:       "",
		},
		{
			name:            "patched tag identical to original version",
			originalVersion: "1.0.0",
			patchedTag:      "1.0.0",
			want:            "1.0.0",
		},
		{
			name:            "empty patched tag returns original",
			originalVersion: "1.0.0",
			patchedTag:      "",
			want:            "1.0.0",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := rewriteVersionAnnotation(tc.originalVersion, tc.patchedTag)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestCreateBuildConfigLocalExportCompression(t *testing.T) {
	tests := []struct {
		name                 string
		compression          string
		forceCompression     bool
		wantCompression      string
		wantForceCompression bool
	}{
		{
			name:            "default compression without force compression",
			wantCompression: DefaultLocalExportCompression,
		},
		{
			name:                 "custom compression with force compression",
			compression:          "gzip",
			forceCompression:     true,
			wantCompression:      "gzip",
			wantForceCompression: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pipeR, pipeW := io.Pipe()
			defer pipeR.Close()
			defer pipeW.Close()

			buildConfig, err := createBuildConfig(
				"example.com/app:patched",
				false,
				false,
				pipeW,
				nil,
				"patched",
				tc.compression,
				tc.forceCompression,
			)
			require.NoError(t, err)
			require.Len(t, buildConfig.SolveOpt.Exports, 1)

			export := buildConfig.SolveOpt.Exports[0]
			assert.Equal(t, client.ExporterDocker, export.Type)
			assert.Equal(t, tc.wantCompression, export.Attrs["compression"])
			_, hasForceCompression := export.Attrs["force-compression"]
			assert.Equal(t, tc.wantForceCompression, hasForceCompression)
		})
	}
}

func TestCreateBuildConfigPushDoesNotSetLocalCompressionAttrs(t *testing.T) {
	pipeR, pipeW := io.Pipe()
	defer pipeR.Close()
	defer pipeW.Close()

	buildConfig, err := createBuildConfig(
		"example.com/app:patched",
		false,
		true,
		pipeW,
		nil,
		"patched",
		"gzip",
		true,
	)
	require.NoError(t, err)
	require.Len(t, buildConfig.SolveOpt.Exports, 1)

	export := buildConfig.SolveOpt.Exports[0]
	assert.Equal(t, client.ExporterImage, export.Type)
	assert.NotContains(t, export.Attrs, "oci-mediatypes", "Docker-format output must not be silently converted to carry annotations")
	assert.NotContains(t, export.Attrs, "compression")
	assert.NotContains(t, export.Attrs, "force-compression")
}

func TestCreateBuildConfigDoesNotCopyStaleSourceLineage(t *testing.T) {
	pipeR, pipeW := io.Pipe()
	defer pipeR.Close()
	defer pipeW.Close()

	buildConfig, err := createBuildConfig(
		"example.com/app:patched",
		true,
		true,
		pipeW,
		map[string]string{
			"org.opencontainers.image.source": "https://example.com/source",
			"sh.copa.patch.origin.name":       "example.com/stale:latest",
			"sh.copa.patch.origin.digest":     "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		},
		"patched",
		"",
		false,
	)
	require.NoError(t, err)

	attrs := buildConfig.SolveOpt.Exports[0].Attrs
	assert.Equal(t, "https://example.com/source", attrs["annotation.org.opencontainers.image.source"])
	assert.NotContains(t, attrs, "annotation.sh.copa.patch.origin.name")
	assert.NotContains(t, attrs, "annotation.sh.copa.patch.origin.digest")
}

func TestValidateSourcePolicyRegexSelector(t *testing.T) {
	for selector, allowed := range map[string]bool{
		`docker\-image://docker\.io/library/almalinux:(.*)`:                                         true,
		`^docker-image://docker\.io/library/almalinux:9$`:                                           true,
		`docker-image://docker.io/library/almalinux:9|docker-image://quay.io/almalinuxorg/9-base:9`: true,
		`docker-image://docker.io/library/almalinux:9|docker-image://docker.io/library/debian:12`:   false,
		`docker-image://docker.io/library/(almalinux|debian):.*`:                                    false,
		`docker-image://.*`: false,
		`^docker-image://docker\.io/library/almalinux?:9$`: false,
		`docker-image://docker.io/library/almalinux`:       false,
		`almalinux:9`: false,
	} {
		t.Run(selector, func(t *testing.T) {
			err := validateSourcePolicy(&sourcepolicy.Policy{Rules: []*sourcepolicy.Rule{{
				Selector: &sourcepolicy.Selector{Identifier: selector, MatchType: sourcepolicy.MatchType_REGEX},
				Updates:  &sourcepolicy.Update{Identifier: "docker-image://mirror.example.com/library/almalinux:9"},
			}}})
			if allowed {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "AlmaLinux is not supported")
			}
		})
	}
}
