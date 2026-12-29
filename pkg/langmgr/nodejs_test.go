package langmgr

import (
	"context"
	"strings"
	"testing"

	"github.com/moby/buildkit/client/llb"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateNodePackageName(t *testing.T) {
	tests := []struct {
		name        string
		packageName string
		wantErr     bool
	}{
		{
			name:        "valid simple name",
			packageName: "express",
			wantErr:     false,
		},
		{
			name:        "valid scoped package",
			packageName: "@babel/core",
			wantErr:     false,
		},
		{
			name:        "valid with dashes",
			packageName: "node-fetch",
			wantErr:     false,
		},
		{
			name:        "invalid empty",
			packageName: "",
			wantErr:     true,
		},
		{
			name:        "invalid shell injection",
			packageName: "package; rm -rf /",
			wantErr:     true,
		},
		{
			name:        "invalid too long",
			packageName: string(make([]byte, 215)),
			wantErr:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateNodePackageName(tt.packageName)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestValidateNodeVersion(t *testing.T) {
	tests := []struct {
		name    string
		version string
		wantErr bool
	}{
		{
			name:    "valid semver",
			version: "1.2.3",
			wantErr: false,
		},
		{
			name:    "valid with v prefix",
			version: "v1.2.3",
			wantErr: false,
		},
		{
			name:    "valid pre-release",
			version: "1.2.3-beta.1",
			wantErr: false,
		},
		{
			name:    "invalid empty",
			version: "",
			wantErr: true,
		},
		{
			name:    "invalid shell injection",
			version: "1.2.3; rm -rf /",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateNodeVersion(tt.version)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestIsValidNodeVersion(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    bool
	}{
		{
			name:    "valid semver",
			version: "1.2.3",
			want:    true,
		},
		{
			name:    "valid with v prefix",
			version: "v1.2.3",
			want:    true,
		},
		{
			name:    "valid pre-release",
			version: "1.2.3-beta.1",
			want:    true,
		},
		{
			name:    "invalid format",
			version: "not-a-version",
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isValidNodeVersion(tt.version)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestIsLessThanNodeVersion(t *testing.T) {
	tests := []struct {
		name string
		v1   string
		v2   string
		want bool
	}{
		{
			name: "v1 less than v2",
			v1:   "1.0.0",
			v2:   "2.0.0",
			want: true,
		},
		{
			name: "v1 equal to v2",
			v1:   "1.0.0",
			v2:   "1.0.0",
			want: false,
		},
		{
			name: "v1 greater than v2",
			v1:   "2.0.0",
			v2:   "1.0.0",
			want: false,
		},
		{
			name: "with v prefix",
			v1:   "v1.0.0",
			v2:   "v2.0.0",
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isLessThanNodeVersion(tt.v1, tt.v2)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestFilterNodePackages(t *testing.T) {
	langUpdates := unversioned.LangUpdatePackages{
		{Name: "express", Type: utils.NodePackages},
		{Name: "requests", Type: utils.PythonPackages},
		{Name: "lodash", Type: utils.NodePackages},
	}

	result := filterNodePackages(langUpdates)

	assert.Len(t, result, 2)
	assert.Equal(t, "express", result[0].Name)
	assert.Equal(t, "lodash", result[1].Name)
}

func TestNodejsManagerInstallUpdates(t *testing.T) {
	tests := []struct {
		name         string
		manifest     *unversioned.UpdateManifest
		ignoreErrors bool
		wantErr      bool
	}{
		{
			name: "no node packages",
			manifest: &unversioned.UpdateManifest{
				LangUpdates: unversioned.LangUpdatePackages{},
			},
			ignoreErrors: false,
			wantErr:      false,
		},
		{
			name: "python packages only",
			manifest: &unversioned.UpdateManifest{
				LangUpdates: unversioned.LangUpdatePackages{
					{
						Name:             "requests",
						InstalledVersion: "2.27.0",
						FixedVersion:     "2.28.0",
						Type:             utils.PythonPackages,
					},
				},
			},
			ignoreErrors: false,
			wantErr:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &buildkit.Config{
				ImageState: llb.Image("node:18-alpine"),
			}
			ctx := context.Background()
			manager := &nodejsManager{config: config, workingFolder: "/tmp/test"}
			state, errPkgs, err := manager.InstallUpdates(ctx, &config.ImageState, tt.manifest, tt.ignoreErrors)

			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, state)
				assert.Equal(t, 0, len(errPkgs))
			}
		})
	}
}

func TestGetUniqueLatestUpdatesNode(t *testing.T) {
	nodeComparer := VersionComparer{isValidNodeVersion, isLessThanNodeVersion}

	tests := []struct {
		name         string
		updates      unversioned.LangUpdatePackages
		ignoreErrors bool
		wantCount    int
		wantErr      bool
	}{
		{
			name:         "empty updates",
			updates:      unversioned.LangUpdatePackages{},
			ignoreErrors: false,
			wantCount:    0,
			wantErr:      false,
		},
		{
			name: "single update",
			updates: unversioned.LangUpdatePackages{
				{Name: "express", FixedVersion: "4.18.2"},
			},
			ignoreErrors: false,
			wantCount:    1,
			wantErr:      false,
		},
		{
			name: "duplicate package, different versions",
			updates: unversioned.LangUpdatePackages{
				{Name: "express", FixedVersion: "4.18.1"},
				{Name: "express", FixedVersion: "4.18.2"},
			},
			ignoreErrors: false,
			wantCount:    1,
			wantErr:      false,
		},
		{
			name: "invalid version",
			updates: unversioned.LangUpdatePackages{
				{Name: "express", FixedVersion: "not-a-version"},
			},
			ignoreErrors: false,
			wantCount:    0,
			wantErr:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := GetUniqueLatestUpdates(tt.updates, nodeComparer, tt.ignoreErrors)

			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.Len(t, result, tt.wantCount)
			}
		})
	}
}

func TestGetPackageBaseName(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"unscoped package", "lodash", "lodash"},
		{"scoped package", "@babel/core", "core"},
		{"scoped with dashes", "@types/node", "node"},
		{"package with dots", "es5-ext", "es5-ext"},
		{"empty string", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, getPackageBaseName(tt.input))
		})
	}
}

func TestGetNpmTarballURL(t *testing.T) {
	tests := []struct {
		name     string
		pkg      string
		version  string
		expected string
	}{
		{"unscoped package", "lodash", "4.17.21", "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
		{"scoped package", "@babel/core", "7.24.0", "https://registry.npmjs.org/@babel%2Fcore/-/core-7.24.0.tgz"},
		{"scoped with dashes", "@types/node", "20.11.0", "https://registry.npmjs.org/@types%2Fnode/-/node-20.11.0.tgz"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, getNpmTarballURL(tt.pkg, tt.version))
		})
	}
}

func TestNodeDownloadScript(t *testing.T) {
	script := nodeDownloadScript("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "/tmp/lodash-4.17.21.tgz")

	// Node.js only honors HTTP_PROXY/HTTPS_PROXY/NO_PROXY when NODE_USE_ENV_PROXY=1.
	assert.True(t, strings.HasPrefix(script, `NODE_USE_ENV_PROXY=1 node -e "`), script)
	assert.Contains(t, script, `dl('\''https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz'\'')`)
	assert.Contains(t, script, `f.createWriteStream('\''/tmp/lodash-4.17.21.tgz'\'')`)
}

func TestParseDownloadFailures(t *testing.T) {
	data := []byte("WARN: failed to download lodash@4.17.21, skipping\n" +
		"INFO: Replacing @babel/core in node_modules/@babel/core with version 7.26.0\n" +
		"WARN: failed to download @babel/core@7.26.0, skipping\n" +
		"WARN: failed to download lodash@4.17.21, skipping\n")
	assert.Equal(t, []string{"lodash", "@babel/core"}, parseDownloadFailures(data))
	assert.Empty(t, parseDownloadFailures(nil))
	assert.Empty(t, parseDownloadFailures([]byte("nothing here\n")))
}

func TestShellQuote(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "simple path",
			in:   "/app",
			want: "'/app'",
		},
		{
			name: "path with single quote",
			in:   "/tmp/o'hare/app",
			want: "'/tmp/o'\"'\"'hare/app'",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, shellQuote(tt.in))
		})
	}
}

func TestUnplacedAppUpdates(t *testing.T) {
	tests := []struct {
		name    string
		updates unversioned.LangUpdatePackages
		want    []string
	}{
		{
			name:    "no updates",
			updates: nil,
			want:    nil,
		},
		{
			name: "pkgPath inside an application",
			updates: unversioned.LangUpdatePackages{
				{Name: "lodash", PkgPath: "app/node_modules/lodash/package.json"},
			},
			want: nil,
		},
		{
			name: "no pkgPath",
			updates: unversioned.LangUpdatePackages{
				{Name: "lodash"},
			},
			want: []string{"lodash"},
		},
		{
			name: "unusable pkgPath",
			updates: unversioned.LangUpdatePackages{
				{Name: "lodash", PkgPath: "app/package-lock.json"},
			},
			want: []string{"lodash"},
		},
		{
			name: "nested node_modules is out of scope",
			updates: unversioned.LangUpdatePackages{
				{Name: "a", PkgPath: "app/node_modules/b/node_modules/a/package.json"},
			},
			want: nil,
		},
		{
			name: "mixed, names are deduplicated",
			updates: unversioned.LangUpdatePackages{
				{Name: "lodash", PkgPath: "app/node_modules/lodash/package.json"},
				{Name: "minimist"},
				{Name: "minimist", PkgPath: ""},
			},
			want: []string{"minimist"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := newNpmReport()
			report.appDependencies(tt.updates)
			names, err := report.unpatchedApps(false)
			assert.Equal(t, tt.want, names)
			if len(tt.want) > 0 {
				assert.ErrorContains(t, err, "no usable pkgPath")
			} else {
				assert.NoError(t, err)
			}
			names, err = report.unpatchedApps(true)
			assert.NoError(t, err)
			assert.Equal(t, tt.want, names)
		})
	}
}

func TestNodeAppRootManifest(t *testing.T) {
	for _, root := range []string{"var/lib/ghost/versions/6.60.0/package.json", "/app/package.json", "package.json"} {
		t.Run(root, func(t *testing.T) {
			report := newNpmReport()
			updates := unversioned.LangUpdatePackages{
				{Name: "ghost", PkgPath: root},
				{Name: "lodash", PkgPath: "app/node_modules/lodash/package.json"},
			}
			assert.Equal(t, updates[1:], report.appDependencies(updates))
			names, err := report.unpatchedApps(false)
			assert.NoError(t, err)
			assert.Equal(t, []string{"ghost"}, names)
		})
	}
}

func TestNodeAppRootWithMissingPath(t *testing.T) {
	report := newNpmReport()
	deps := report.appDependencies(unversioned.LangUpdatePackages{
		{Name: "ghost", PkgPath: "app/package.json"},
		{Name: "lodash"},
	})
	assert.Empty(t, deps)
	names, err := report.unpatchedApps(false)
	assert.ErrorContains(t, err, "no usable pkgPath")
	assert.ElementsMatch(t, []string{"ghost", "lodash"}, names)
	names, err = report.unpatchedApps(true)
	assert.NoError(t, err)
	assert.ElementsMatch(t, []string{"ghost", "lodash"}, names)
}

// A package directory has one version, so two reported ones must not become one update.
func TestNodeVersionsInOneDirectoryAreNotMerged(t *testing.T) {
	row := func(installed, fixed, pkgPath string) unversioned.UpdatePackage {
		return unversioned.UpdatePackage{Name: "lib", Type: utils.NodePackages, InstalledVersion: installed, FixedVersion: fixed, PkgPath: pkgPath}
	}
	nm := &nodejsManager{}
	state := llb.Scratch()
	got, unpatched, err := nm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: unversioned.LangUpdatePackages{
		row("1.2.3", "1.2.4", "app/node_modules/lib/package.json"), row("2.0.0", "2.0.7", "/app/node_modules/lib"),
	}}, false)
	require.NoError(t, err)
	assert.Same(t, &state, got)
	assert.Equal(t, []string{"lib"}, unpatched)
	require.Len(t, nm.targetOutcomes, 2)
	for _, outcome := range nm.targetOutcomes {
		assert.Equal(t, unversioned.TargetStatusSkipped, outcome.Status)
	}
}
