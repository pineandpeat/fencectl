package supplychain

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// RegistryVerifier checks live npm/PyPI metadata for hallucinated (404) or brand-new (< MinAgeDays) packages.
type RegistryVerifier struct {
	Client      *http.Client
	NPMBaseURL  string
	PyPIBaseURL string
	MinAgeDays  int
}

// DefaultVerifier returns a live verifier pointing at official npm and PyPI registries.
func DefaultVerifier() *RegistryVerifier {
	return &RegistryVerifier{
		Client:      &http.Client{Timeout: 5 * time.Second},
		NPMBaseURL:  "https://registry.npmjs.org",
		PyPIBaseURL: "https://pypi.org/pypi",
		MinAgeDays:  7,
	}
}

// VerifyPackage queries the upstream registry to detect non-existent (slopsquatted/hallucinated)
// or suspiciously newly published packages.
func (v *RegistryVerifier) VerifyPackage(ctx context.Context, ecosystem, pkg string) (*Finding, error) {
	if v.Client == nil {
		v.Client = &http.Client{Timeout: 5 * time.Second}
	}
	minAge := v.MinAgeDays
	if minAge <= 0 {
		minAge = 7
	}

	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	name := strings.TrimSpace(pkg)
	if name == "" {
		return nil, fmt.Errorf("package name is required")
	}

	switch eco {
	case "npm":
		base := v.NPMBaseURL
		if base == "" {
			base = "https://registry.npmjs.org"
		}
		endpoint := strings.TrimRight(base, "/") + "/" + url.PathEscape(name)
		return v.checkNPM(ctx, endpoint, name, minAge)

	case "pypi", "pip", "python":
		base := v.PyPIBaseURL
		if base == "" {
			base = "https://pypi.org/pypi"
		}
		endpoint := strings.TrimRight(base, "/") + "/" + url.PathEscape(name) + "/json"
		return v.checkPyPI(ctx, endpoint, name, minAge)

	default:
		return nil, fmt.Errorf("unsupported registry ecosystem %q (supported: npm, pypi)", ecosystem)
	}
}

func (v *RegistryVerifier) checkNPM(ctx context.Context, endpoint, name string, minAgeDays int) (*Finding, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return &Finding{
			RuleID:      "supply-chain/hallucinated-package",
			Title:       "Non-existent npm package (potential AI hallucination / slopsquatting target)",
			Reason:      fmt.Sprintf("npm registry returned 404 for %q", name),
			Remediation: "Verify the package name before installing; hallucinated names are frequently claimed by attackers.",
			Critical:    true,
		}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("npm registry returned HTTP %d", resp.StatusCode)
	}

	var doc struct {
		Time map[string]string `json:"time"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, err
	}
	if createdStr, ok := doc.Time["created"]; ok {
		if created, err := time.Parse(time.RFC3339, createdStr); err == nil {
			ageDays := int(time.Since(created).Hours() / 24)
			if ageDays < minAgeDays {
				return &Finding{
					RuleID:      "supply-chain/newly-published-package",
					Title:       "Suspiciously new npm package",
					Reason:      fmt.Sprintf("npm package %q was created only %d day(s) ago (< %d-day threshold)", name, ageDays, minAgeDays),
					Remediation: "Audit package source, maintainer reputation, and repository link before installing brand-new packages.",
					Critical:    false,
				}, nil
			}
		}
	}
	return nil, nil
}

func (v *RegistryVerifier) checkPyPI(ctx context.Context, endpoint, name string, minAgeDays int) (*Finding, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return &Finding{
			RuleID:      "supply-chain/hallucinated-package",
			Title:       "Non-existent PyPI package (potential AI hallucination / slopsquatting target)",
			Reason:      fmt.Sprintf("PyPI returned 404 for %q", name),
			Remediation: "Verify the exact package name on pypi.org before installing.",
			Critical:    true,
		}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("PyPI returned HTTP %d", resp.StatusCode)
	}

	var doc struct {
		Releases map[string][]struct {
			UploadTime string `json:"upload_time_iso_8601"`
		} `json:"releases"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, err
	}

	var earliest time.Time
	for _, files := range doc.Releases {
		for _, f := range files {
			if f.UploadTime == "" {
				continue
			}
			if t, err := time.Parse(time.RFC3339, f.UploadTime); err == nil {
				if earliest.IsZero() || t.Before(earliest) {
					earliest = t
				}
			}
		}
	}
	if !earliest.IsZero() {
		ageDays := int(time.Since(earliest).Hours() / 24)
		if ageDays < minAgeDays {
			return &Finding{
				RuleID:      "supply-chain/newly-published-package",
				Title:       "Suspiciously new PyPI package",
				Reason:      fmt.Sprintf("PyPI package %q was first uploaded only %d day(s) ago (< %d-day threshold)", name, ageDays, minAgeDays),
				Remediation: "Audit package source and author identity before installing brand-new PyPI packages.",
				Critical:    false,
			}, nil
		}
	}
	return nil, nil
}
