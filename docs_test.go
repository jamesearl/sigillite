package sigillite_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/jamesearl/sigillite/config"
)

var jsonBlockRE = regexp.MustCompile("(?ms)^ *```json\n(.*?)^ *```$")

func docPages(t *testing.T) []string {
	t.Helper()
	pages, err := filepath.Glob(filepath.Join("docs", "*.md"))
	if err != nil || len(pages) == 0 {
		t.Fatalf("docs: %v %v", pages, err)
	}
	return append([]string{"README.md"}, pages...)
}

func jsonBlocks(t *testing.T, page string) []string {
	t.Helper()
	data, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range jsonBlockRE.FindAllStringSubmatch(string(data), -1) {
		out = append(out, m[1])
	}
	return out
}

// sample is a string the pattern matches whole, built from each class's first rune (its last with last) and each
// repetition's minimum count
func sample(t *testing.T, pattern string, last bool) string {
	t.Helper()
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		t.Fatalf("%q: %v", pattern, err)
	}
	var b strings.Builder
	var walk func(r *syntax.Regexp)
	walk = func(r *syntax.Regexp) {
		switch r.Op {
		case syntax.OpLiteral:
			b.WriteString(string(r.Rune))
		case syntax.OpCharClass:
			if last {
				b.WriteRune(r.Rune[len(r.Rune)-1])
			} else {
				b.WriteRune(r.Rune[0])
			}
		case syntax.OpConcat:
			for _, s := range r.Sub {
				walk(s)
			}
		case syntax.OpCapture, syntax.OpAlternate, syntax.OpPlus:
			walk(r.Sub[0])
		case syntax.OpRepeat:
			for range r.Min {
				walk(r.Sub[0])
			}
		case syntax.OpStar, syntax.OpQuest, syntax.OpEmptyMatch:
		default:
			t.Fatalf("%q: no sample for %v", pattern, r.Op)
		}
	}
	walk(re)
	if !regexp.MustCompile(`^(?:` + pattern + `)$`).MatchString(b.String()) {
		t.Fatalf("%q fails to match its sample %q", pattern, b.String())
	}
	return b.String()
}

// files stands in for what an instance names: each profile by its base name from profiles/, each upstream key a
// sample of its profile's key_pattern (the previous key another one), and a digest per path, so no two digest files
// hold the same digest
func files(t *testing.T, block string) config.Reader {
	t.Helper()
	var inst struct {
		Profiles  map[string]string `json:"profiles"`
		Upstreams []struct {
			Profile         string `json:"profile"`
			KeyFile         string `json:"key_file"`
			PreviousKeyFile string `json:"previous_key_file"`
		} `json:"upstreams"`
	}
	if err := json.Unmarshal([]byte(block), &inst); err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	for _, u := range inst.Upstreams {
		if u.KeyFile == "" {
			continue
		}
		data, err := os.ReadFile(filepath.Join("profiles", filepath.Base(inst.Profiles[u.Profile])))
		if err != nil {
			t.Fatal(err)
		}
		var p struct {
			KeyPattern string `json:"key_pattern"`
		}
		if err := json.Unmarshal(data, &p); err != nil {
			t.Fatal(err)
		}
		keys[u.KeyFile] = sample(t, p.KeyPattern, false)
		if u.PreviousKeyFile != "" {
			keys[u.PreviousKeyFile] = sample(t, p.KeyPattern, true)
		}
	}
	return func(path string) ([]byte, error) {
		if key, ok := keys[path]; ok {
			return []byte(key + "\n"), nil
		}
		switch filepath.Ext(path) {
		case ".json":
			return os.ReadFile(filepath.Join("profiles", filepath.Base(path)))
		case ".sha256":
			sum := sha256.Sum256([]byte(path))
			return []byte(hex.EncodeToString(sum[:]) + "\n"), nil
		}
		return nil, os.ErrNotExist
	}
}

func kind(t *testing.T, block string) string {
	t.Helper()
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(block), &top); err != nil {
		t.Fatalf("%v in\n%s", err, block)
	}
	switch {
	case top["upstreams"] != nil:
		return "instance"
	case top["routes"] != nil:
		return "profile"
	}
	return ""
}

func load(t *testing.T, block string) error {
	t.Helper()
	switch kind(t, block) {
	case "instance":
		_, err := config.Parse([]byte(block), files(t, block))
		return err
	case "profile":
		_, err := config.ParseProfile([]byte(block))
		return err
	}
	t.Fatalf("neither an instance nor a profile:\n%s", block)
	return nil
}

func TestDocsJSONLoads(t *testing.T) {
	instances := 0
	for _, page := range docPages(t) {
		for i, b := range jsonBlocks(t, page) {
			if err := load(t, b); err != nil {
				t.Errorf("%s block %d: %v", page, i, err)
			}
			if kind(t, b) != "instance" {
				continue
			}
			instances++
			if !strings.Contains(b, `"routes": [`) {
				t.Fatalf("%s block %d: no grant routes", page, i)
			}
			if err := load(t, strings.Replace(b, `"routes": [`, `"routes": ["no_such_route", `, 1)); err == nil {
				t.Errorf("%s block %d loads with a grant naming an unknown route", page, i)
			}
		}
	}
	if instances == 0 {
		t.Fatal("no instance block")
	}
}

func TestSampleKeyPatterns(t *testing.T) {
	profiles, err := filepath.Glob(filepath.Join("profiles", "*.json"))
	if err != nil || len(profiles) == 0 {
		t.Fatalf("profiles: %v %v", profiles, err)
	}
	patterns := 0
	for _, f := range profiles {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var p struct {
			KeyPattern string `json:"key_pattern"`
		}
		if err := json.Unmarshal(data, &p); err != nil {
			t.Fatal(err)
		}
		if p.KeyPattern == "" {
			continue
		}
		patterns++
		if first, last := sample(t, p.KeyPattern, false), sample(t, p.KeyPattern, true); first == last {
			t.Errorf("%s: one sample %q for both keys", f, first)
		}
	}
	if patterns == 0 {
		t.Fatal("no key_pattern")
	}
	sample(t, `a(b|c)+d?e*[x-z]{2,}`, false)
}

var tableRowRE = regexp.MustCompile("(?m)^\\| `([a-z0-9]+\\.json)` \\| [^|]+ \\| ([^|]+) \\|")

func TestProfileTables(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("profiles", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("profiles: %v %v", files, err)
	}
	for _, page := range []string{"README.md", filepath.Join("docs", "profiles.md")} {
		data, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		rows := map[string][]string{}
		for _, m := range tableRowRE.FindAllStringSubmatch(string(data), -1) {
			names := strings.Split(strings.TrimSpace(m[2]), ", ")
			sort.Strings(names)
			rows[m[1]] = names
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			p, err := config.ParseProfile(data)
			if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			var want []string
			for name := range p.Routes {
				want = append(want, name)
			}
			sort.Strings(want)
			base := filepath.Base(f)
			if got, ok := rows[base]; !ok || !slices.Equal(got, want) {
				t.Errorf("%s: %s lists %v, the profile has %v", page, base, got, want)
			}
			delete(rows, base)
		}
		for f := range rows {
			t.Errorf("%s lists %s, which profiles/ lacks", page, f)
		}
	}
}
