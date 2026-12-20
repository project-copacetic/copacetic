package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOSEvidence(t *testing.T) {
	for _, tc := range []struct {
		body           string
		confirmed, eol bool
	}{
		{`{"result":{"isEol":true}}`, true, true},
		{`{"result":{"isEol":false,"isMaintained":false}}`, true, false},
		{`{"result":{"isMaintained":false}}`, false, false},
		{`{"result":{"isEol":null}}`, false, false},
		{`{"result":{"name":"3.17","isEol":true}}`, false, false},
		{`{"result":{"isEol":true}`, false, false},
	} {
		t.Run(tc.body, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/mirror/alpine/releases/3.20":
					http.NotFound(w, r)
				case "/mirror/alpine-linux/releases/3.20":
					fmt.Fprint(w, tc.body)
				default:
					t.Errorf("unexpected path: %s", r.URL.Path)
				}
			}))
			defer s.Close()
			eol, err := CheckOS(t.Context(), s.URL+"/mirror/", "alpine", "3.20.1")
			require.Equal(t, tc.confirmed, err == nil)
			require.Equal(t, tc.eol, eol)
		})
	}
}

func TestOSLookupBoundaries(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mirror/alpine/releases/3.20":
			http.Redirect(w, r, "/outside", http.StatusFound)
		case "/mirror/debian/releases/12":
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer s.Close()
	for _, base := range []string{"invalid", s.URL + "/../", s.URL + "/?q=test"} {
		require.Error(t, ValidateEndpoint(base))
	}
	for _, v := range []string{"3.20.1", "3.20/../other", "unknown"} {
		_, err := CheckOS(t.Context(), s.URL+"/mirror", "alpine", v)
		require.Error(t, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	_, err := CheckOS(ctx, s.URL+"/mirror", "debian", "bookworm")
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestOSLookupCanceledDuringRequest(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	s := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		cancel(errors.New("private cancellation reason"))
		<-r.Context().Done()
	}))
	defer s.Close()
	eol, err := CheckOS(ctx, s.URL, "debian", "12")
	require.False(t, eol)
	require.ErrorIs(t, err, context.Canceled)
	require.NotContains(t, err.Error(), "private")
	require.NotContains(t, err.Error(), s.URL)
}

func TestOSRedirectCannotChangeRelease(t *testing.T) {
	for _, tc := range []struct{ name, product, cycle, redirect string }{
		{"different cycle", "ubuntu", "20.04", "/products/ubuntu/releases/24.04"},
		{"different product", "ubuntu", "20.04", "/products/other/releases/20.04"},
		{"alias without 404", "alpine", "3.20", "/products/alpine-linux/releases/3.20"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requested := "/products/" + tc.product + "/releases/" + tc.cycle
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == requested {
					http.Redirect(w, r, tc.redirect, http.StatusFound)
					return
				}
				t.Errorf("followed a redirect to %s", r.URL.Path)
				fmt.Fprint(w, `{"result":{"isEol":false,"isMaintained":true}}`)
			}))
			defer server.Close()
			base := server.URL + "/products"
			_, err := CheckOS(t.Context(), base, tc.product, tc.cycle)
			require.Error(t, err)
			_, _, err = CheckEOSL(base, tc.product, tc.cycle)
			require.Error(t, err)
		})
	}
}
