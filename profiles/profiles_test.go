package profiles_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jamesearl/sigillite/config"
)

func profiles(t *testing.T) map[string]*config.Profile {
	t.Helper()
	files, err := filepath.Glob("*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no profiles")
	}
	out := map[string]*config.Profile{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		p, err := config.ParseProfile(data)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		out[f] = p
	}
	return out
}

// a profile's name is its file's stem and the upstream version it was checked against
func TestProfileNames(t *testing.T) {
	for f, p := range profiles(t) {
		stem := strings.TrimSuffix(f, ".json")
		if !regexp.MustCompile(`^` + regexp.QuoteMeta(stem) + `-[0-9]+(\.[0-9]+)+$`).MatchString(p.Name) {
			t.Errorf("%s: name %q", f, p.Name)
		}
	}
}

// no deny rule of a profile covers a path one of its routes allows, under any method
func TestDenyRulesSpareRoutes(t *testing.T) {
	for f, p := range profiles(t) {
		for _, r := range p.Routes {
			for _, d := range p.Deny {
				if d.Covers(r.Rule) {
					t.Errorf("%s: %s covers %s", f, d.Text, r.Rule.Text)
				}
			}
		}
	}
}
