package discovery

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"regexp"
	"strings"

	purl "github.com/package-url/packageurl-go"
	"golang.org/x/mod/semver"
)

var (
	installedNPM = regexp.MustCompile(`(?:/node_modules|^/usr/share/nodejs)/(?:@[^/]+/)?[^/]+/package\.json$`)
	npmName      = regexp.MustCompile(`^(?:@[a-z0-9_-][a-z0-9._~-]*/)?[a-z0-9_-][a-z0-9._~-]*$`)
)

func (m *metadata) npm(ctx context.Context, file string, r *io.SectionReader) error {
	data, err := metadataBytes(ctx, r, maxMetadataFile)
	if err != nil {
		return err
	}
	var pkg struct {
		Name          string `json:"name"`
		Version       string `json:"version"`
		Private       bool   `json:"private"`
		Resolved      string `json:"_resolved"`
		PublishConfig struct {
			Registry string `json:"registry"`
			Access   string `json:"access"`
		} `json:"publishConfig"`
	}
	if json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &pkg) != nil ||
		len(pkg.Name) > 214 || !npmName.MatchString(strings.ToLower(pkg.Name)) || len(pkg.Version) > maxMetadataField ||
		!semver.IsValid("v"+pkg.Version) || strings.Count(pkg.Version, ".") < 2 {
		return errors.New("invalid installed npm package.json")
	}
	registry := strings.TrimSuffix(pkg.PublishConfig.Registry, "/")
	private := pkg.Private || pkg.PublishConfig.Access == "restricted" || (registry != "" && registry != "https://registry.npmjs.org")
	if pkg.Resolved != "" && !strings.HasPrefix(pkg.Resolved, "https://registry.npmjs.org/") && !strings.HasPrefix(pkg.Resolved, "https://registry.yarnpkg.com/") {
		private = true
	}
	return m.library(file, purl.TypeNPM, strings.ToLower(pkg.Name), pkg.Version, private)
}
