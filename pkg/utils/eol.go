package utils

import (
	"strings"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

type EOLProductInfo struct {
	IsEOL        bool   `json:"isEol"`
	EOLDate      string `json:"eolFrom"`
	IsMaintained bool   `json:"isMaintained"`
}

type EOLAPIResponse struct {
	SchemaVersion string         `json:"schema_version"`
	GeneratedAt   string         `json:"generated_at"`
	Result        EOLProductInfo `json:"result"`
}

var apiBaseURL = lifecycle.DefaultEOLAPIBaseURL

// SetEOLAPIBaseURL allows configuration of the EOL API base URL.
func SetEOLAPIBaseURL(url string) {
	if url != "" {
		apiBaseURL = url
	}
}

// GetEOLAPIBaseURL returns the current EOL API base URL.
func GetEOLAPIBaseURL() string {
	// Do not turn an invalid mirror into an empty (public) or valid endpoint.
	if lifecycle.ValidateEndpoint(apiBaseURL) != nil {
		return apiBaseURL
	}
	return strings.TrimSuffix(apiBaseURL, "/")
}

func CheckEOSL(osType, osVersion string) (bool, string, error) {
	return lifecycle.CheckEOSL(apiBaseURL, osType, osVersion)
}
