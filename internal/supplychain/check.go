package supplychain

import (
	"fmt"
	"net/url"
	"strings"
)

// Finding describes a supply-chain or package-hallucination/typosquatting issue.
type Finding struct {
	RuleID      string
	Title       string
	Reason      string
	Remediation string
	Critical    bool
}

var popularPyPI = []string{
	"requests", "urllib3", "numpy", "pandas", "scipy", "matplotlib", "scikit-learn",
	"torch", "tensorflow", "transformers", "fastapi", "uvicorn", "pydantic", "django",
	"flask", "sqlalchemy", "pytest", "black", "ruff", "mypy", "celery", "redis",
	"psycopg2", "httpx", "aiohttp", "beautifulsoup4", "pillow", "boto3", "cryptography",
	"pyyaml", "click", "typer", "rich", "openai", "anthropic", "langchain", "tiktoken",
	"beautifulsoup", "selenium", "playwright", "jinja2", "alembic", "gunicorn",
}

var popularNPM = []string{
	"react", "react-dom", "next", "typescript", "lodash", "axios", "express", "zod",
	"vitest", "jest", "esbuild", "vite", "webpack", "tailwindcss", "eslint", "prettier",
	"prisma", "drizzle-orm", "dotenv", "chalk", "commander", "yargs", "inquirer",
	"cross-env", "nodemon", "tsx", "tsup", "fastify", "hono", "koa", "socket.io",
	"mongoose", "sequelize", "ioredis", "openai", "stripe", "uuid", "dayjs", "date-fns",
	"lucide-react", "framer-motion", "svelte", "vue", "nuxt", "astro", "playwright",
}

var popularCargo = []string{
	"serde", "serde_json", "tokio", "clap", "reqwest", "anyhow", "thiserror", "tracing",
	"axum", "actix-web", "sqlx", "diesel", "regex", "chrono", "uuid", "rand", "rayon",
	"futures", "hyper", "tonic", "prost", "walkdir", "tempfile",
}

var knownMaliciousTypos = map[string]string{
	"crossenv":         "cross-env",
	"event-stream":     "known compromised npm package",
	"reqeusts":         "requests",
	"requestss":        "requests",
	"urlib3":           "urllib3",
	"python3-dateutil": "python-dateutil",
	"jeIlyfish":        "jellyfish",
	"colourama":        "colorama",
	"lodahs":           "lodash",
	"axois":            "axios",
	"expres":           "express",
	"pydanitc":         "pydantic",
	"fastpai":          "fastapi",
}

// InspectInstallCommand checks package-install arguments for raw URL/IP installs
// and offline Levenshtein-distance typosquatting against top PyPI/npm/Cargo ecosystems.
func InspectInstallCommand(ecosystem string, args []string) []Finding {
	var out []Finding
	catalog := catalogFor(ecosystem)

	for _, raw := range args {
		tok := strings.TrimSpace(raw)
		if tok == "" || strings.HasPrefix(tok, "-") {
			continue
		}
		// Skip subcommand words like `install`, `add`, `i`, `pip`
		switch strings.ToLower(tok) {
		case "install", "add", "i", "pip", "get", "upgrade", "update", "global":
			continue
		}

		// 1. Check raw URL / IP / untrusted tarball / git+http installs
		if isDirectURL(tok) {
			if isRawIPOrInsecureHTTP(tok) {
				out = append(out, Finding{
					RuleID:      "supply-chain/untrusted-pkg-url",
					Title:       "Package install from raw IP or insecure HTTP URL",
					Reason:      fmt.Sprintf("%s install uses an insecure or IP-based URL (address omitted)", ecosystem),
					Remediation: "Install pinned packages from official registries (npm, PyPI, crates.io) with checksums.",
					Critical:    true,
				})
				continue
			}
			out = append(out, Finding{
				RuleID:      "supply-chain/direct-url-install",
				Title:       "Direct remote URL package install",
				Reason:      fmt.Sprintf("%s install uses a direct URL outside registry checks (address omitted)", ecosystem),
				Remediation: "Verify repository ownership and pin an exact commit SHA before installing.",
				Critical:    false,
			})
			continue
		}

		pkg := normalizePackageName(ecosystem, tok)
		if pkg == "" || len(pkg) < 4 {
			continue
		}

		// 2. Check known malicious typosquats explicitly
		if target, hit := knownMaliciousTypos[strings.ToLower(pkg)]; hit {
			out = append(out, Finding{
				RuleID:      "supply-chain/typosquat-package",
				Title:       "Suspected typosquatted / hallucinated package name",
				Reason:      fmt.Sprintf("%s package %q closely matches high-risk typosquat target (%s)", ecosystem, pkg, target),
				Remediation: fmt.Sprintf("Verify the exact package spelling (did you mean %q?) before installing.", target),
				Critical:    true,
			})
			continue
		}

		// 3. Offline Levenshtein distance == 1 against top popular ecosystem packages
		if match := findCloseTypo(strings.ToLower(pkg), catalog); match != "" {
			out = append(out, Finding{
				RuleID:      "supply-chain/typosquat-package",
				Title:       "Potential typosquatted / AI-hallucinated package name",
				Reason:      fmt.Sprintf("%s package %q is 1 edit away from popular package %q", ecosystem, pkg, match),
				Remediation: fmt.Sprintf("Double-check spelling — did you mean %q? Attackers register 1-char typos (slopsquatting).", match),
				Critical:    true,
			})
		}
	}

	return out
}

func catalogFor(eco string) []string {
	switch eco {
	case "pypi":
		return popularPyPI
	case "npm":
		return popularNPM
	case "cargo":
		return popularCargo
	default:
		return nil
	}
}

func isDirectURL(s string) bool {
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "git+http://") ||
		strings.HasPrefix(lower, "git+https://") ||
		strings.HasPrefix(lower, "git+ssh://")
}

func isRawIPOrInsecureHTTP(raw string) bool {
	trimmed := strings.TrimPrefix(strings.ToLower(raw), "git+")
	if strings.HasPrefix(trimmed, "http://") {
		return true
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if host == "" {
		return false
	}
	// Check raw IPv4 literal
	isIP := true
	for _, r := range host {
		if (r < '0' || r > '9') && r != '.' {
			isIP = false
			break
		}
	}
	return isIP
}

func normalizePackageName(eco, tok string) string {
	// Skip local paths like ./pkg or ../pkg or requirements.txt
	if strings.HasPrefix(tok, ".") || strings.HasPrefix(tok, "/") || strings.HasSuffix(tok, ".txt") || strings.HasSuffix(tok, ".whl") {
		return ""
	}
	s := tok
	if eco == "npm" {
		// Scoped packages like @types/node@1.0.0 -> ignore scope for typosquat check
		if strings.HasPrefix(s, "@") {
			return ""
		}
		if idx := strings.IndexByte(s, '@'); idx > 0 {
			s = s[:idx]
		}
		return s
	}
	// Strip Python/Cargo version specifiers: pkg==1.0, pkg>=2.0, pkg[extra]
	for _, sep := range []string{"==", ">=", "<=", "~=", "!=", ">", "<", "[", "@"} {
		if idx := strings.Index(s, sep); idx > 0 {
			s = s[:idx]
		}
	}
	return s
}

func findCloseTypo(candidate string, catalog []string) string {
	for _, known := range catalog {
		if candidate == known {
			return ""
		}
	}
	for _, known := range catalog {
		// Only flag length >= 5 for single-edit typos to avoid short-name false positives
		if len(known) < 5 {
			continue
		}
		diffLen := len(candidate) - len(known)
		if diffLen < -1 || diffLen > 1 {
			continue
		}
		if levenshtein(candidate, known) == 1 || isAdjacentTransposition(candidate, known) {
			return known
		}
	}
	return ""
}

func isAdjacentTransposition(a, b string) bool {
	if len(a) != len(b) || len(a) < 5 {
		return false
	}
	diffs := make([]int, 0, 3)
	for i := 0; i < len(a); i++ {
		if a[i] != b[i] {
			diffs = append(diffs, i)
			if len(diffs) > 2 {
				return false
			}
		}
	}
	return len(diffs) == 2 && diffs[1] == diffs[0]+1 && a[diffs[0]] == b[diffs[1]] && a[diffs[1]] == b[diffs[0]]
}

func levenshtein(a, b string) int {
	la, lb := len(a), len(b)
	prev := make([]int, lb+1)
	curr := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		curr[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			curr[j] = m
		}
		prev, curr = curr, prev
	}
	return prev[lb]
}
