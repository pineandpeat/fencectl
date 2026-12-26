package cli

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pineandpeat/fencectl/internal/supplychain"
)

func TestRegistryChecksSeparateUnavailableAndRefused(t *testing.T) {
	fixture(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		case "/old":
			fmt.Fprint(w, `{"time":{"created":"2003-02-01T00:01:02Z"}}`)
		case "/recent":
			fmt.Fprintf(w, `{"time":{"created":%q}}`, time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
		case "/demo-project/":
			if r.Header.Get("Accept") != "application/vnd.pypi.simple.v1+json" {
				t.Error("expected PyPI JSON index")
			}
			fmt.Fprint(w, `{"files":[{"upload-time":"2020-01-01T00:00:00Z"},{"upload-time":"2016-01-01T00:00:00Z"}]}`)
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"npm", "old"}, 0}, {[]string{"npm", "recent"}, 11}, {[]string{"npm", "missing"}, 10},
		{[]string{"npm", "unavailable"}, 2}, {[]string{"npm", "missing", "unavailable"}, 2}, {[]string{"pypi", "Demo__Project"}, 0},
	} {
		verifier := supplychain.DefaultVerifier()
		verifier.PyPIBaseURL, verifier.NPMBaseURL = srv.URL, srv.URL
		if got := checkPackages(append([]string{"--verify-registry"}, tc.args...), verifier); got != tc.want {
			t.Errorf("%q exit=%d", tc.args, got)
		}
	}
}
