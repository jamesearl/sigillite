package projection

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func mustParse(t *testing.T, paths ...string) *Spec {
	t.Helper()
	s, err := Parse(paths)
	if err != nil {
		t.Fatalf("%q: %v", paths, err)
	}
	return s
}

func TestParse(t *testing.T) {
	name31 := strings.Repeat("n", 31)
	for _, c := range [][]string{
		{"[].id"}, {"a"}, {"a.b"}, {"[].a.b"}, {"a[].b"}, {"[][].x"}, {"a[][].b"}, {"_x"}, {"x-y"}, {"0"}, {"A9_-z"},
		{name31}, {"[]." + name31}, {"a.b.c.d.e.f.g.h"}, {"[][][][][][][].h"}, {"[].a[].b[].c[].d"},
		{"[].a", "[].b"}, {"a.b", "a.c"}, {"a", "A"}, {"[].id", "[].Id", "[].ID"}, {"a.b.c", "a.b.d", "a.e"},
		{"[].a.b", "[].a.c", "[].d"}, {"a[].b", "a[].c"}, {"[].a-b", "[].a_b"},
	} {
		if got := mustParse(t, c...).Paths(); !slices.Equal(got, c) {
			t.Errorf("%q: paths %q", c, got)
		}
	}
}

func TestParseBadPaths(t *testing.T) {
	for _, p := range []string{"", "[]", "[][]", ".a", "a.", "a..b", "a.[]", "[]a", "a[]", "[].a[]", "[ ]", "[", "]",
		"[x]", "[0]", "a b", " a", "a ", "a/b", "a.b.", strings.Repeat("n", 32), "[]." + strings.Repeat("n", 32),
		"a.b.c.d.e.f.g.h.i", "[][][][][][][][].i", "é", "a\x00", "$a", "a:b", "*", "a,b", "a\nb", "a\tb", `a"b`,
		`a\b`, "a.*", "[]..a", "[].[]", "[]]", "[[]].a", ".", "a.b..", "a\u00a0", "a\xff"} {
		if _, err := Parse([]string{p}); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestParseCountCap(t *testing.T) {
	var paths []string
	for i := 0; i < MaxPaths; i++ {
		paths = append(paths, fmt.Sprintf("[].f%d", i))
	}
	if s := mustParse(t, paths...); len(s.Paths()) != MaxPaths {
		t.Errorf("%d", len(s.Paths()))
	}
	if _, err := Parse(append(paths, "[].one-more")); err == nil {
		t.Errorf("%d paths accepted", MaxPaths+1)
	}
	if _, err := Parse(nil); err == nil {
		t.Error("no paths accepted")
	}
}

func TestParseContradictions(t *testing.T) {
	for _, c := range [][]string{
		{"a", "a"}, {"a.b", "a"}, {"[].a", "[].a.b"}, {"[].a", "[].a[].b"}, {"a.b.c", "a.b"}, {"b", "[].a"}, {"a.b", "a[].c"},
		{"a[].b", "a.c"}, {"[].a.b", "[].a[].b"}, {"[][].a", "[].b"},
		{"[].x", "[].y", "[].x"},
	} {
		if _, err := Parse(c); err == nil {
			t.Errorf("%q accepted", c)
		}
	}
}

func TestParseErrorPath(t *testing.T) {
	for _, c := range []struct {
		paths []string
		want  []string
	}{
		{[]string{"a..b"}, []string{`"a..b"`}},
		{[]string{"[].x", "[].x"}, []string{`"[].x"`, "twice"}},
		{[]string{"a", "a.b"}, []string{`"a"`, `"a.b"`, "covers"}},
		{[]string{"[].a.b", "[].a"}, []string{`"[].a.b"`, `"[].a"`, "covers"}},
		{[]string{"[].a", "b"}, []string{`"[].a"`, `"b"`}},
	} {
		_, err := Parse(c.paths)
		if err == nil {
			t.Fatalf("%q accepted", c.paths)
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%q: %v lacks %s", c.paths, err, w)
			}
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"[].id", "a.b\na.c", "[].a\nb", "a\na.b", "[][].x", "a[].b", "a..b", "", "[]",
		strings.Repeat("a.", 9) + "a", strings.Repeat("a.", 7) + "a", strings.Repeat("n", MaxName), strings.Repeat("n", MaxName+1),
		"[]." + strings.Repeat("n", MaxName+1)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		paths := strings.Split(text, "\n")
		s, err := Parse(paths)
		valid := len(paths) <= MaxPaths
		for _, p := range paths {
			valid = valid && grammarOracle(p)
		}
		if err != nil {
			if s != nil {
				t.Fatal("a spec with an error")
			}
			if valid && consistentOracle(paths) {
				t.Fatalf("%q refused: %v", paths, err)
			}
			return
		}
		if !valid || !consistentOracle(paths) {
			t.Fatalf("%q accepted", paths)
		}
		if strings.Join(s.Paths(), "\n") != text {
			t.Fatalf("paths %q", s.Paths())
		}
	})
}

// grammarOracle is the path grammar written as a plain loop over steps, separate from the parser's
func grammarOracle(p string) bool {
	var steps []string
	for i := 0; i < len(p); {
		switch {
		case strings.HasPrefix(p[i:], "[]"):
			steps = append(steps, "[]")
			i += 2
		case p[i] == '.' && i > 0:
			j := i + 1
			for j < len(p) && strings.IndexByte(nameBytes, p[j]) >= 0 {
				j++
			}
			if j == i+1 || j-i-1 > MaxName {
				return false
			}
			steps = append(steps, p[i+1:j])
			i = j
		case i == 0:
			j := 0
			for j < len(p) && strings.IndexByte(nameBytes, p[j]) >= 0 {
				j++
			}
			if j == 0 || j > MaxName {
				return false
			}
			steps = append(steps, p[:j])
			i = j
		default:
			return false
		}
	}
	return len(steps) > 0 && len(steps) <= MaxSteps && steps[len(steps)-1] != "[]"
}

const nameBytes = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"

func stepsOf(p string) []string {
	var out []string
	for i := 0; i < len(p); {
		if strings.HasPrefix(p[i:], "[]") {
			out = append(out, "[]")
			i += 2
			continue
		}
		if p[i] == '.' {
			i++
		}
		j := i
		for j < len(p) && p[j] != '.' && p[j] != '[' {
			j++
		}
		out = append(out, "."+p[i:j])
		i = j
	}
	return out
}

// consistentOracle compares every pair of valid paths: none equal, none a step prefix of another, and where two
// share a prefix the next steps agree on array or object
func consistentOracle(paths []string) bool {
	if len(paths) == 0 {
		return false
	}
	for i := range paths {
		for j := range paths {
			if i == j {
				continue
			}
			a, b := stepsOf(paths[i]), stepsOf(paths[j])
			k := 0
			for k < len(a) && k < len(b) && a[k] == b[k] {
				k++
			}
			if k == len(a) || k == len(b) {
				return false
			}
			if (a[k] == "[]") != (b[k] == "[]") {
				return false
			}
		}
	}
	return true
}
