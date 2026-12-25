package supplychain

import "testing"

func TestInspectInstallCommandCatchesTyposquatAndUntrustedURL(t *testing.T) {
	if f := InspectInstallCommand("pypi", []string{"install", "reqeusts"}); len(f) == 0 {
		t.Fatal("expected typosquat finding for reqeusts")
	}
	if f := InspectInstallCommand("npm", []string{"install", "lodahs"}); len(f) == 0 {
		t.Fatal("expected typosquat finding for lodahs")
	}
	if f := InspectInstallCommand("pypi", []string{"install", "http://198.51.100.1/pkg.whl"}); len(f) == 0 || !f[0].Critical {
		t.Fatalf("expected critical untrusted URL finding, got %+v", f)
	}
	if f := InspectInstallCommand("pypi", []string{"install", "requests", "fastapi", "pydantic"}); len(f) != 0 {
		t.Fatalf("unexpected findings for legitimate packages: %+v", f)
	}
	if f := InspectInstallCommand("npm", []string{"install", "lodash", "express", "zod"}); len(f) != 0 {
		t.Fatalf("unexpected findings for legitimate npm packages: %+v", f)
	}
}
