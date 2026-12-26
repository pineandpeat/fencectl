package supplychain

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// RegistryVerifier checks the age of a public package name. It never sends
// arbitrary package specifications, local paths or archive URLs to a registry.
type RegistryVerifier struct {
	Client      *http.Client
	NPMBaseURL  string
	PyPIBaseURL string
	MinAgeDays  int
}

const (
	npmRegistry      = "https://registry.npmjs.org"
	pythonIndex      = "https://pypi.org/simple"
	maxMetadataBytes = 32 << 20
)

var (
	npmName          = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`)
	pythonName       = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)
	pythonSeparators = regexp.MustCompile(`[-_.]+`)
)

func DefaultVerifier() *RegistryVerifier {
	return &RegistryVerifier{Client: &http.Client{Timeout: 5 * time.Second}, NPMBaseURL: npmRegistry, PyPIBaseURL: pythonIndex, MinAgeDays: 7}
}

func (v *RegistryVerifier) VerifyPackage(ctx context.Context, ecosystem, pkg string) (*Finding, error) {
	name := strings.TrimSpace(pkg)
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	var endpoint, accept string
	switch eco {
	case "npm":
		if !npmName.MatchString(name) || len(name) > 214 {
			return nil, fmt.Errorf("expected a public npm name without a version")
		}
		base := v.NPMBaseURL
		if base == "" {
			base = npmRegistry
		}
		endpoint = strings.TrimRight(base, "/") + "/" + url.PathEscape(name)
		accept = "application/json"
	case "pypi", "pip", "python":
		if !pythonName.MatchString(name) || strings.HasSuffix(strings.ToLower(name), ".whl") {
			return nil, fmt.Errorf("expected a public Python project name")
		}
		base := v.PyPIBaseURL
		if base == "" {
			base = pythonIndex
		}
		name = pythonSeparators.ReplaceAllString(strings.ToLower(name), "-")
		endpoint = strings.TrimRight(base, "/") + "/" + name + "/"
		accept = "application/vnd.pypi.simple.v1+json"
	default:
		return nil, fmt.Errorf("registry verification requires npm or pypi")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid registry endpoint")
	}
	req.Header.Set("Accept", accept)
	client := http.Client{Timeout: 5 * time.Second}
	if v.Client != nil {
		client = *v.Client
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("registry request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return &Finding{RuleID: "supply-chain/hallucinated-package", Title: "Package name missing from the public registry", Reason: fmt.Sprintf("%s returned 404 for %q", eco, name), Remediation: "Verify the registry and exact package name before installing.", Critical: true}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry returned HTTP %d", resp.StatusCode)
	}

	// The PyPI Simple JSON API reports upload times per file. Only inspect
	// fields needed for the age check and reject incomplete or trailing data.
	var doc struct {
		Time struct {
			Created string `json:"created"`
		} `json:"time"`
		Files []struct {
			UploadTime string `json:"upload-time"`
		} `json:"files"`
	}
	limited := &io.LimitedReader{R: resp.Body, N: maxMetadataBytes + 1}
	dec := json.NewDecoder(limited)
	if dec.Decode(&doc) != nil || dec.Decode(new(any)) != io.EOF || limited.N == 0 {
		return nil, fmt.Errorf("invalid or oversized registry metadata")
	}
	var first time.Time
	if eco == "npm" {
		first, _ = time.Parse(time.RFC3339, doc.Time.Created)
	} else {
		for _, file := range doc.Files {
			uploaded, err := time.Parse(time.RFC3339, file.UploadTime)
			if err == nil && (first.IsZero() || uploaded.Before(first)) {
				first = uploaded
			}
		}
	}
	if first.IsZero() || first.After(time.Now()) {
		return nil, fmt.Errorf("registry provides no usable publication date")
	}
	minAge := v.MinAgeDays
	if minAge <= 0 {
		minAge = 7
	}
	days := int(time.Since(first) / (24 * time.Hour))
	if days < minAge {
		return &Finding{RuleID: "supply-chain/newly-published-package", Title: "Recent package publication", Reason: fmt.Sprintf("Earliest known publication of %s package %q is %d days old (threshold %d days)", eco, name, days, minAge), Remediation: "Review source and ownership before installing."}, nil
	}
	return nil, nil
}
