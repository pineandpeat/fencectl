package clientfiles

import (
	"path"
	"strings"
	"testing"
)

func TestCatalogConsistency(t *testing.T) {
	paths := Paths()
	seen := map[string]bool{}
	for i, f := range All() {
		if seen[f.Path] || f.Path == "" || path.Clean(f.Path) != f.Path || f.Path != strings.ToLower(f.Path) || f.Client == "" || path.IsAbs(f.Path) || strings.HasPrefix(f.Path, "..") {
			t.Fatalf("inconsistent mapping: %v", f)
		}
		seen[f.Path] = true
		if paths[i] != f.Path || Client(f.Path) != f.Client || !IsControl(f.Path) || !IsControl("/project/"+f.Path) || IsControl(f.Path+".bak") {
			t.Errorf("inconsistent lookup %s", f.Path)
		}
	}
	if Client("ordinary.json") != "" || IsControl("xopencode.json") {
		t.Error("recognized unrelated file")
	}
}
