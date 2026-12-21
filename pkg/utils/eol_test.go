package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func useEOLServer(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	base := GetEOLAPIBaseURL()
	t.Cleanup(func() { SetEOLAPIBaseURL(base) })
	SetEOLAPIBaseURL(server.URL + "/products/")
}

func TestCheckEOSL(t *testing.T) {
	for _, tt := range []struct {
		name    string
		product EOLProductInfo
		eol     bool
		date    string
	}{
		{"EOL", EOLProductInfo{IsEOL: true, EOLDate: "2022-06-30"}, true, "2022-06-30"},
		{"maintained", EOLProductInfo{IsMaintained: true, EOLDate: "2026-07-01"}, false, "2026-07-01"},
		{"unmaintained", EOLProductInfo{}, true, "Unknown"},
		{"EOL despite maintenance", EOLProductInfo{IsEOL: true, IsMaintained: true, EOLDate: "NULL"}, true, "Unknown"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			useEOLServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/products/alpine/releases/3.18" || r.UserAgent() != "copacetic" {
					t.Errorf("unexpected request: %s (%s)", r.URL, r.UserAgent())
				}
				_ = json.NewEncoder(w).Encode(EOLAPIResponse{Result: tt.product})
			})
			eol, date, err := CheckEOSL(OSTypeAlpine, "3.18.4")
			require.NoError(t, err)
			require.Equal(t, tt.eol, eol)
			require.Equal(t, tt.date, date)
		})
	}
}

func TestCheckEOSLMirrorAlias(t *testing.T) {
	const base = "https://mirror.example/internal/products/"
	previous := GetEOLAPIBaseURL()
	t.Cleanup(func() { SetEOLAPIBaseURL(previous) })
	SetEOLAPIBaseURL(base)
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	alpine := []string{"alpine/releases/3.18", "alpine-linux/releases/3.18"}
	for _, tc := range []struct {
		name, distro, version string
		paths                 []string
		status                int
		body, date            string
		eol, wantErr          bool
	}{
		{"canonical product", "alpine", "3.18.4", alpine, 200, `{"result":{"isEol":true,"eolFrom":"2025-05-09"}}`, "2025-05-09", true, false},
		{"no maintenance field", "alpine", "3.18", alpine, 200, `{"result":{"isEol":false}}`, "Unknown", false, false},
		{"wrong cycle", "alpine", "3.18", alpine, 200, `{"result":{"name":"3.17","isEol":true}}`, "", false, true},
		{"no decision", "alpine", "3.18", alpine, 200, `{"result":{}}`, "", false, true},
		{"canonical cycle", "redhat", "8.9", []string{"redhat/releases/8.9", "rhel/releases/8"}, 200, `{"result":{"name":"8","isMaintained":false}}`, "Unknown", true, false},
		{"both missing", "rocky", "8.5", []string{"rocky/releases/8", "rocky-linux/releases/8"}, 404, "", "Not in EOL DB", false, false},
		{"same route", "debian", "12", []string{"debian/releases/12"}, 404, "", "Not in EOL DB", false, false},
		{"unmapped", "customos", "v2", []string{"customos/releases/v2"}, 404, "", "Not in EOL DB", false, false},
		{"server failure", "alpine", "3.18", alpine[:1], 500, "", "", false, true},
		{"malformed response", "alpine", "3.18", alpine[:1], 200, `{`, "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			http.DefaultTransport = eolTransport(func(req *http.Request) (*http.Response, error) {
				require.Less(t, calls, len(tc.paths))
				require.Equal(t, base+tc.paths[calls], req.URL.String())
				calls++
				if calls < len(tc.paths) {
					return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			eol, date, err := CheckEOSL(tc.distro, tc.version)
			require.Equal(t, len(tc.paths), calls)
			require.Equal(t, tc.wantErr, err != nil)
			require.Equal(t, tc.eol, eol)
			require.Equal(t, tc.date, date)
		})
	}
}

func TestCheckEOSLInvalidInput(t *testing.T) {
	useEOLServer(t, func(w http.ResponseWriter, r *http.Request) { t.Errorf("unexpected request to %s", r.URL) })
	for _, tt := range [][2]string{{"", "1"}, {"debian", ""}} {
		_, _, err := CheckEOSL(tt[0], tt[1])
		require.Error(t, err)
	}
	for _, tt := range [][2]string{{"debian", " 1"}, {"ubuntu", "LTS"}, {"../debian", "12"}, {"custom", "%2Fsecret"}, {"custom", "1?secret"}, {"alpine", "3.18./secret"}} {
		eol, date, err := CheckEOSL(tt[0], tt[1])
		require.NoError(t, err)
		require.False(t, eol)
		require.Equal(t, "Normalization Failed", date)
	}
}

func TestCheckEOSLMirrorErrors(t *testing.T) {
	for _, code := range []int{200, 302, 500} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			useEOLServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/products/debian/releases/12" {
					t.Errorf("escaped mirror path: %s", r.URL)
				}
				w.Header().Set("Location", "/secret")
				w.WriteHeader(code)
				_, _ = io.WriteString(w, "secret")
			})
			_, _, err := CheckEOSL("debian", "12")
			require.Error(t, err)
			require.NotContains(t, err.Error(), "secret")
			require.NotContains(t, err.Error(), GetEOLAPIBaseURL())
		})
	}
}

type eolTransport func(*http.Request) (*http.Response, error)

func (fn eolTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestCheckEOSLHTTPContextErrors(t *testing.T) {
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		for _, stage := range []string{"request", "body"} {
			t.Run(stage+"/"+cause.Error(), func(t *testing.T) {
				http.DefaultTransport = eolTransport(func(r *http.Request) (*http.Response, error) {
					err := fmt.Errorf("private: %s: %w", r.URL, cause)
					if stage == "request" {
						return nil, err
					}
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(iotest.ErrReader(err))}, nil
				})
				eol, date, err := CheckEOSL("debian", "12")
				require.False(t, eol)
				require.Empty(t, date)
				require.ErrorIs(t, err, cause)
				require.NotContains(t, err.Error(), "private")
				require.NotContains(t, err.Error(), GetEOLAPIBaseURL())
			})
		}
	}
}

func TestCheckEOSLDeadlineDuringFinalRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := http.DefaultTransport
		defer func() { http.DefaultTransport = old }()
		var calls int
		http.DefaultTransport = eolTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls < 5 {
				return &http.Response{StatusCode: http.StatusTooManyRequests, Body: http.NoBody}, nil
			}
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		_, date, err := CheckEOSL("debian", "12")
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Empty(t, date, "a timed-out request is not an HTTP 429 response")
	})
}

func TestRetryOn429(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := http.DefaultTransport
		defer func() { http.DefaultTransport = old }()
		var calls int
		http.DefaultTransport = eolTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			code := http.StatusTooManyRequests
			if calls == 3 {
				code = http.StatusOK
			}
			return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(`{"result":{"isEol":false,"isMaintained":true,"eolFrom":"2026-07-01"}}`))}, nil
		})
		start := time.Now()
		eol, date, err := CheckEOSL("debian", "11")
		require.NoError(t, err)
		require.False(t, eol)
		require.Equal(t, "2026-07-01", date)
		require.Equal(t, 3, calls)
		require.Equal(t, 3*time.Second, time.Since(start))

		start = time.Now()
		eol, date, err = CheckEOSL("ubuntu", "22.04")
		require.ErrorContains(t, err, "retry timeout exceeded")
		require.False(t, eol)
		require.Equal(t, "API Rate Limited", date)
		require.Equal(t, 15*time.Second, time.Since(start))
		require.Equal(t, 8, calls)
	})
}

func TestSetEOLAPIBaseURL(t *testing.T) {
	original := GetEOLAPIBaseURL()
	t.Cleanup(func() { SetEOLAPIBaseURL(original) })
	require.Equal(t, "https://endoflife.date/api/v1/products", original)
	const mirror = "https://example.com/api/v1/products"
	for _, base := range []string{mirror, mirror + "/", ""} {
		SetEOLAPIBaseURL(base)
		require.Equal(t, mirror, GetEOLAPIBaseURL())
	}
}

func TestCheckEOSLNoPublicFallback(t *testing.T) {
	original := GetEOLAPIBaseURL()
	t.Cleanup(func() { SetEOLAPIBaseURL(original) })
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	calls := 0
	http.DefaultTransport = eolTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		require.Equal(t, "https://mirror.example/products/debian/releases/12", r.URL.String())
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": {original + "/debian/releases/12"}}, Body: http.NoBody}, nil
	})
	for _, base := range []string{"/", "https://mirror.example/products#/", "https://mirror.example/products//", "https://mirror.example/products/"} {
		SetEOLAPIBaseURL(base)
		if base != "https://mirror.example/products/" {
			require.Equal(t, base, GetEOLAPIBaseURL())
		}
		_, _, err := CheckEOSL("debian", "12")
		require.Error(t, err)
		require.NotContains(t, err.Error(), "mirror.example")
		require.NotContains(t, err.Error(), original)
	}
	require.Equal(t, 1, calls)
}

func TestCheckEOSLRoutes(t *testing.T) {
	tests := []struct {
		name               string
		osType             string
		osVersion          string
		expectedAPIProduct string
		expectedAPIVersion string
	}{
		// Debian codename tests
		{"Debian buzz", "debian", "buzz", "debian", "1"},
		{"Debian rex", "debian", "rex", "debian", "1"},
		{"Debian bo", "debian", "bo", "debian", "1"},
		{"Debian hamm", "debian", "hamm", "debian", "2"},
		{"Debian slink", "debian", "slink", "debian", "2"},
		{"Debian potato", "debian", "potato", "debian", "2"},
		{"Debian woody", "debian", "woody", "debian", "3"},
		{"Debian sarge", "debian", "sarge", "debian", "3"},
		{"Debian etch", "debian", "etch", "debian", "4"},
		{"Debian lenny", "debian", "lenny", "debian", "5"},
		{"Debian squeeze", "debian", "squeeze", "debian", "6"},
		{"Debian wheezy", "debian", "wheezy", "debian", "7"},
		{"Debian jessie", "debian", "jessie", "debian", "8"},
		{"Debian stretch", "debian", "stretch", "debian", "9"},
		{"Debian buster", "debian", "buster", "debian", "10"},
		{"Debian bullseye", "debian", "bullseye", "debian", "11"},
		{"Debian bookworm", "debian", "bookworm", "debian", "12"},
		{"Debian trixie", "debian", "trixie", "debian", "13"},
		{"Debian forky", "debian", "forky", "debian", "14"},
		{"Debian unknown codename", "debian", "unknown", "debian", "unknown"},

		// Debian numeric version tests
		{"Debian numeric version", "debian", "11.5", "debian", "11"},
		{"Debian numeric single", "debian", "10", "debian", "10"},
		{"Debian leading zero", "debian", "0.1", "debian", "0"},
		{"Debian nonnumeric prefix", "debian", "ubuntu20.04", "debian", "ubuntu20.04"},

		// Ubuntu tests
		{"Ubuntu LTS uppercase", "ubuntu", "20.04 LTS", "ubuntu", "20.04"},
		{"Ubuntu LTS lowercase", "ubuntu", "18.04 lts", "ubuntu", "18.04"},
		{"Ubuntu no LTS", "ubuntu", "21.10", "ubuntu", "21.10"},
		{"Ubuntu three parts", "ubuntu", "20.04.3", "ubuntu", "20.04"},
		{"Ubuntu single part", "ubuntu", "20", "ubuntu", "20"},

		// Alpine tests
		{"Alpine two parts", "alpine", "3.18", "alpine", "3.18"},
		{"Alpine three parts", "alpine", "3.18.1", "alpine", "3.18"},
		{"Alpine single part", "alpine", "3", "alpine", "3"},

		// CentOS/RHEL/Rocky/Alma tests
		{"CentOS with decimal", "centos", "8.4", "centos", "8"},
		{"CentOS with suffix", "centos", "8.4-stream", "centos", "8"},
		{"Mariner with suffix", "mariner", "2.0-preview", "cbl-mariner", "2"},
		{"RHEL single digit", "rhel", "9", "rhel", "9"},
		{"Rocky Linux", "rocky", "8.5", "rocky", "8"},
		{"Alma Linux", "alma", "9.1", "alma", "9"},

		// Amazon Linux tests
		{"Amazon Linux", "amazon", "2", "amazon-linux", "2"},
		{"Amazon Linux version", "amazon", "2023", "amazon-linux", "2023"},

		// Mariner/CBL-Mariner tests
		{"Mariner", "mariner", "2.0", "cbl-mariner", "2"},
		{"CBL-Mariner", "cbl-mariner", "1.0", "cbl-mariner", "1"},

		// Azure Linux tests
		{"Azure Linux", "azurelinux", "3.0", "azure-linux", "3"},
		{"Azure Linux no decimal", "azurelinux", "2", "azure-linux", "2"},

		// Case sensitivity tests
		{"Uppercase OS type", "DEBIAN", "STRETCH", "debian", "9"},
		{"Mixed case", "Ubuntu", "20.04 LTS", "ubuntu", "20.04"},

		// Unknown OS type
		{"Unknown OS", "unknown", "1.0", "unknown", "1.0"},
		{"Custom OS", "customos", "v2.1", "customos", "v2.1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useEOLServer(t, func(w http.ResponseWriter, r *http.Request) {
				if want := "/products/" + tt.expectedAPIProduct + "/releases/" + tt.expectedAPIVersion; r.URL.Path != want {
					t.Errorf("got %s, want %s", r.URL.Path, want)
				}
				fmt.Fprint(w, `{"result":{"isMaintained":true}}`)
			})
			eol, _, err := CheckEOSL(tt.osType, tt.osVersion)
			require.NoError(t, err)
			require.False(t, eol)
		})
	}
}

func TestCheckEOSLUsesCanonicalPublicRoutes(t *testing.T) {
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	for _, tc := range []struct{ distro, version, route string }{
		{"alpine", "3.18.4", "alpine-linux/releases/3.18"},
		{"centos-stream", "9.1", "centos-stream/releases/9"},
		{"redhat", "8.9", "rhel/releases/8"},
		{"rocky", "8.9", "rocky-linux/releases/8"},
		{"alma", "8.9", "almalinux/releases/8"},
	} {
		t.Run(tc.distro, func(t *testing.T) {
			http.DefaultTransport = eolTransport(func(r *http.Request) (*http.Response, error) {
				require.Equal(t, "https://endoflife.date/api/v1/products/"+tc.route, r.URL.String())
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"result":{"isEol":true,"eolFrom":"2025-05-09"}}`))}, nil
			})
			eol, date, err := CheckEOSL(tc.distro, tc.version)
			require.NoError(t, err)
			require.True(t, eol)
			require.Equal(t, "2025-05-09", date)
		})
	}
}
