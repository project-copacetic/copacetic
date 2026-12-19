package lifecycle

import (
	"context"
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
