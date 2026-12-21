package langmgr

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
)

// Registry metadata is advisory: the same report must install the same pin
// regardless of registry availability, publication time or package age.
func warnRegistryReleases(ctx context.Context, kind string, updates unversioned.LangUpdatePackages) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	seen := map[string]bool{}
	for i := range updates {
		if ctx.Err() != nil {
			return
		}
		u := &updates[i]
		endpoint := releaseEndpoint(kind, u.Name, u.FixedVersion)
		if endpoint == "" || seen[endpoint] {
			continue
		}
		seen[endpoint] = true
		reason, err := releaseWarning(ctx, endpoint)
		if err != nil {
			log.Debugf("Skipping release check for %s: %v", u.Name, err)
			continue
		}
		if reason != "" {
			log.Warnf("%s@%s: %s; retaining the scanner-selected version", u.Name, u.FixedVersion, reason)
		}
	}
}

// Request a single version rather than downloading the entire release history.
func releaseEndpoint(kind, name, version string) string {
	if version == "" || name == "" {
		return ""
	}
	switch kind {
	case utils.PythonPackages:
		return "https://pypi.org/pypi/" + url.PathEscape(name) + "/" + url.PathEscape(version) + "/json"
	case utils.NodePackages:
		return "https://registry.npmjs.org/" + url.PathEscape(name) + "/" + url.PathEscape(version)
	case utils.DotNetPackages:
		return "https://api.nuget.org/v3/registration5-gz-semver2/" + url.PathEscape(strings.ToLower(name)) + "/" + url.PathEscape(nugetVersionKey(version)) + ".json"
	default:
		return ""
	}
}

func releaseWarning(ctx context.Context, endpoint string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	client := http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("release metadata: HTTP %d", resp.StatusCode)
	}
	var release struct {
		Info struct {
			Yanked bool `json:"yanked"`
		} `json:"info"`
		Deprecated any   `json:"deprecated"`
		Listed     *bool `json:"listed"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&release); err != nil {
		return "", err
	}
	switch {
	case release.Info.Yanked:
		return "release yanked on PyPI", nil
	case release.Listed != nil && !*release.Listed:
		return "release unlisted on NuGet", nil
	}
	switch d := release.Deprecated.(type) {
	case string:
		if strings.TrimSpace(d) != "" {
			return "release deprecated on npm", nil
		}
	case bool:
		if d {
			return "release deprecated on npm", nil
		}
	}
	return "", nil
}
