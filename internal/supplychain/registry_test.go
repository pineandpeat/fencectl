package supplychain

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRegistryVerifierCatchesHallucinatedAndBrandNewPackages(t *testing.T) {
	recent := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	old := time.Now().UTC().Add(-400 * 24 * time.Hour).Format(time.RFC3339)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/npm/fake-hallucinated-pkg":
			w.WriteHeader(http.StatusNotFound)
		case "/npm/brand-new-pkg":
			fmt.Fprintf(w, `{"time":{"created":%q}}`, recent)
		case "/npm/established-pkg":
			fmt.Fprintf(w, `{"time":{"created":%q}}`, old)
		case "/pypi/nonexistent-py/json":
			w.WriteHeader(http.StatusNotFound)
		case "/pypi/fresh-py/json":
			fmt.Fprintf(w, `{"releases":{"0.0.1":[{"upload_time_iso_8601":%q}]}}`, recent)
		case "/pypi/mature-py/json":
			fmt.Fprintf(w, `{"releases":{"1.0.0":[{"upload_time_iso_8601":%q}]}}`, old)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	v := &RegistryVerifier{
		Client:      srv.Client(),
		NPMBaseURL:  srv.URL + "/npm",
		PyPIBaseURL: srv.URL + "/pypi",
		MinAgeDays:  7,
	}

	ctx := context.Background()

	if f, err := v.VerifyPackage(ctx, "npm", "fake-hallucinated-pkg"); err != nil || f == nil || f.RuleID != "supply-chain/hallucinated-package" {
		t.Fatalf("expected hallucinated npm finding, got f=%+v err=%v", f, err)
	}
	if f, err := v.VerifyPackage(ctx, "npm", "brand-new-pkg"); err != nil || f == nil || f.RuleID != "supply-chain/newly-published-package" {
		t.Fatalf("expected newly-published npm finding, got f=%+v err=%v", f, err)
	}
	if f, err := v.VerifyPackage(ctx, "npm", "established-pkg"); err != nil || f != nil {
		t.Fatalf("expected clean established npm package, got f=%+v err=%v", f, err)
	}
	if f, err := v.VerifyPackage(ctx, "pypi", "nonexistent-py"); err != nil || f == nil || f.RuleID != "supply-chain/hallucinated-package" {
		t.Fatalf("expected hallucinated pypi finding, got f=%+v err=%v", f, err)
	}
	if f, err := v.VerifyPackage(ctx, "pypi", "fresh-py"); err != nil || f == nil || f.RuleID != "supply-chain/newly-published-package" {
		t.Fatalf("expected newly-published pypi finding, got f=%+v err=%v", f, err)
	}
	if f, err := v.VerifyPackage(ctx, "pypi", "mature-py"); err != nil || f != nil {
		t.Fatalf("expected clean mature pypi package, got f=%+v err=%v", f, err)
	}
}
