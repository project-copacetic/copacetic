package discovery

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"regexp"
	"strings"

	packageurl "github.com/package-url/packageurl-go"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

const (
	includedEvidence  = "runtimeconfig.json includedFrameworks"
	packEvidence      = "deps.json runtime pack"
	dotnetConfig      = ".runtimeconfig.json"
	dotnetDeps        = ".deps.json"
	maxDotnetManifest = 32 << 20
	maxDotnetConfig   = 1 << 20
)

var dotnetVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,3}(-[a-zA-Z0-9.-]+)?(\+[a-zA-Z0-9.-]+)?$`)

func dotnetRuntime(version, evidence string) Component {
	return Component{Type: lifecycle.Runtime, Name: "dotnet", Version: version, Evidence: evidence}
}

func dotnetManifest(name string, data []byte) ([]Component, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	switch {
	case strings.HasSuffix(name, dotnetConfig):
		// The SDK writes includedFrameworks for self-contained apps. Neither
		// framework(s) nor tfm describes an observed runtime installation.
		var config struct {
			Options *struct {
				Included []struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"includedFrameworks"`
			} `json:"runtimeOptions"`
		}
		if len(data) > maxDotnetConfig || json.Unmarshal(data, &config) != nil || config.Options == nil {
			return nil, errors.New("invalid or oversized .NET runtimeconfig.json")
		}
		var components []Component
		for _, framework := range config.Options.Included {
			if framework.Name == "" || !dotnetVersion.MatchString(framework.Version) {
				return nil, errors.New("invalid .NET included framework")
			}
			if strings.EqualFold(framework.Name, "Microsoft.NETCore.App") {
				components = append(components, dotnetRuntime(framework.Version, includedEvidence))
			}
		}
		return components, nil
	case strings.HasSuffix(name, dotnetDeps):
		var deps struct {
			Libraries *dotnetLibraries `json:"libraries"`
		}
		if len(data) > maxDotnetManifest || json.Unmarshal(data, &deps) != nil || deps.Libraries == nil {
			return nil, errors.New("invalid or oversized .NET deps.json")
		}
		return *deps.Libraries, nil
	default:
		return nil, nil
	}
}

// Decode one entry at a time to bound the number of components independently
// of the size of the manifest. Only libraries, not dependency edges, count.
type dotnetLibraries []Component

func (libs *dotnetLibraries) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return errors.New("expected .NET libraries object")
	}
	for count := 0; dec.PeekKind() != '}'; count++ {
		if count >= 65536 {
			return errors.New("too many .NET libraries")
		}
		key, err := dec.ReadToken()
		if err != nil {
			return err
		}
		name, version, _ := strings.Cut(key.String(), "/")
		var lib struct {
			Type string `json:"type"`
		}
		if err := json.UnmarshalDecode(dec, &lib); err != nil {
			return err
		}
		kind := strings.ToLower(lib.Type)
		if kind == "" || name == "" || version == "" {
			return errors.New("invalid .NET library")
		}
		if kind != "package" && kind != "runtimepack" {
			continue
		}
		if len(name) > 512 || len(version) > 512 || !dotnetVersion.MatchString(version) || strings.ContainsAny(name, " \t\r\n\x00\\") {
			return errors.New("invalid .NET library identity")
		}
		// The SDK prefixes runtime pack IDs with "runtimepack.". An app
		// reference or an ASP.NET overlay isn't the core runtime pack.
		id := strings.TrimPrefix(strings.ToLower(name), "runtimepack.")
		if rid, ok := strings.CutPrefix(id, "microsoft.netcore.app.runtime."); ok && rid != "" {
			*libs = append(*libs, dotnetRuntime(version, packEvidence))
		}
		if kind == "package" {
			*libs = append(*libs, Component{
				Type: lifecycle.Library, Ecosystem: packageurl.TypeNuget, Name: name, Version: version,
				PURL: packageurl.NewPackageURL(packageurl.TypeNuget, "", name, version, nil, "").String(), Evidence: "deps.json package",
			})
		}
	}
	_, err := dec.ReadToken()
	return err
}

// A loose app can identify the same runtime in two adjacent manifests. Only
// combine matching versions and ownership, never copies in other directories.
func combineRuntimeManifests(components []Component) []Component {
	type installation struct{ base, version, owner string }
	seen := make(map[installation]int)
	out := components[:0]
	for _, c := range components {
		if c.Type == lifecycle.Runtime && c.Name == dotnetRuntimeName && len(c.Paths) == 1 && (c.Evidence == includedEvidence || c.Evidence == packEvidence) {
			base := strings.TrimSuffix(strings.TrimSuffix(c.Paths[0], dotnetConfig), dotnetDeps)
			key := installation{base, c.Version, c.Owner}
			if i, ok := seen[key]; ok {
				out[i].Paths = append(out[i].Paths, c.Paths...)
				out[i].Evidence = includedEvidence + " and " + packEvidence
				continue
			}
			seen[key] = len(out)
		}
		out = append(out, c)
	}
	return out
}
