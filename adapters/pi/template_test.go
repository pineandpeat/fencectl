package pi

import (
	"os"
	"strings"
	"testing"
)

func TestManualAndInstalledExtensionsUseTheSameHook(t *testing.T) {
	raw, err := os.ReadFile("fencectl-guard.ts")
	if err != nil {
		t.Fatal(err)
	}
	installed := Render(false)
	if installed != string(raw) || strings.Count(installed, `["hook", "pi"]`) != 1 {
		t.Fatal("expected the unmodified enforcing extension with exactly one argument list")
	}
	observed := Render(true)
	if strings.Count(observed, `["hook", "pi", "--shadow"]`) != 1 ||
		strings.Replace(observed, `, "--shadow"`, "", 1) != installed || Render(false) != installed {
		t.Fatal("a shadow installation must change only its own argument list")
	}
}
