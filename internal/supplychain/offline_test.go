package supplychain

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestPackageSpecsAndTokenBoundaries(t *testing.T) {
	cases := []struct{ eco, spec, want string }{
		{"pypi", "requests[security]>=2.28", "requests"},
		{"npm", "@company/internal@1.2.3", ""},
		{"npm", "lodash@4.17.21", "lodash"},
		{"cargo", "serde@1.0", "serde"},
		{"pypi", "./path", ""}, {"pypi", "requirements.txt", ""}, {"pypi", "/path", ""}, {"pypi", "fixture.whl", ""},
	}
	for _, tc := range cases {
		if got := normalizePackageName(tc.eco, tc.spec); got != tc.want {
			t.Errorf("%s: %q", tc.spec, got)
		}
	}
	for _, eco := range []string{"npm", "pypi", "cargo", "unknown"} {
		if len(InspectInstallCommand(eco, []string{"", "--help", "./example", "requirements.txt", "install"})) != 0 {
			t.Error("reported non-package")
		}
	}
	for _, tc := range [][2]string{{"npm", "reacct@1.0.0"}, {"pypi", "reqeusts[extra]>=1"}, {"cargo", "serdeq@1.0"}} {
		hits := InspectInstallCommand(tc[0], []string{tc[1]})
		if len(hits) != 1 || hits[0].RuleID != "supply-chain/typosquat-package" {
			t.Errorf("missing spelling review %s", tc[1])
		}
	}
	if !isAdjacentTransposition("abcdef", "abdcef") || isAdjacentTransposition("abcdef", "fbcdea") {
		t.Error("confused distant substitutions with an adjacent swap")
	}
	for _, url := range []string{"https://[", "https:///missing"} {
		if isRawIPOrInsecureHTTP(url) {
			t.Error("misclassified malformed address")
		}
		hits := InspectInstallCommand("npm", []string{url})
		if len(hits) != 1 || hits[0].RuleID != "supply-chain/direct-url-install" {
			t.Error("did not request review for direct source")
		}
	}
}

type registryTransport func(*http.Request) (*http.Response, error)

func (rt registryTransport) RoundTrip(req *http.Request) (*http.Response, error) { return rt(req) }

func TestDefaultRegistryDestinationsWithoutNetwork(t *testing.T) {
	for _, tc := range []struct{ eco, name, endpoint, mime string }{
		{"npm", "@types/node", "https://registry.npmjs.org/@types%2Fnode", "application/json"},
		{"pypi", "My.demo_package", "https://pypi.org/simple/my-demo-package/", "application/vnd.pypi.simple.v1+json"},
	} {
		called := false
		v := RegistryVerifier{Client: &http.Client{Transport: registryTransport(func(r *http.Request) (*http.Response, error) {
			called = true
			if r.Method != "GET" || r.URL.String() != tc.endpoint || r.Header.Get("Accept") != tc.mime {
				t.Errorf("unexpected request %s %s %s", r.Method, r.URL, r.Header.Get("Accept"))
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"time":{"created":"2001-02-03T12:14:16Z"},"files":[{"upload-time":"2001-02-03T12:14:16Z"}]}`))}, nil
		})}}
		f, err := v.VerifyPackage(t.Context(), tc.eco, tc.name)
		if err != nil || f != nil || !called {
			t.Fatal("unverified package", err)
		}
	}
}
