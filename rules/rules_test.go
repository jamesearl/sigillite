package rules

import (
	"strings"
	"testing"
)

func mustRule(t *testing.T, text string, deny bool, c Case) Rule {
	t.Helper()
	r, err := Parse(text, deny, c)
	if err != nil {
		t.Fatalf("Parse(%q): %v", text, err)
	}
	return r
}

func segs(path string) []string {
	return strings.Split(path[1:], "/")
}

func TestParseBadRules(t *testing.T) {
	cases := []string{
		"", "GET", "GET ", "GET Sessions", "GET /", "GET //Sessions", "GET /Sessions/", "GET  /Sessions",
		"GET /Sessions ", " GET /Sessions", "GET\t/Sessions", "GET /Sessions\n", "get /Sessions", "* /Sessions",
		"G-T /Sessions", "GET /a.b", "GET /a%2F", "GET /Ses*", "GET /*s", "GET /S*s", "GET /a/**/b", "GET /**/a",
		"GET /a**", "GET /a/***", "GET /a/**x", "GET /a.b/**", "GET /a b",
		"GET /a/" + strings.Repeat("b/", 15) + "c", "GET /\u00e9", "GET /a\x00", "ABCDEFGHIJKLMNOPQ /a",
	}
	for _, deny := range []bool{true, false} {
		for _, text := range cases {
			if _, err := Parse(text, deny, Insensitive); err == nil {
				t.Errorf("Parse(%q, deny=%v) accepted", text, deny)
			}
		}
	}
}

func TestDoubleStarPosition(t *testing.T) {
	for _, text := range []string{"GET /Sessions/**", "GET /**", "GET /a/b/**"} {
		if _, err := Parse(text, false, Insensitive); err == nil {
			t.Errorf("route %q with ** accepted", text)
		}
		if _, err := Parse(text, true, Insensitive); err != nil {
			t.Errorf("deny %q rejected: %v", text, err)
		}
	}
}

func TestSegmentLimits(t *testing.T) {
	for _, text := range []string{
		"GET /a", "GET /" + strings.Repeat("a/", 15) + "a", "GET /Items_x", "GET /_", "GET /-", "GET /0",
		"GET /Items/*/Similar", "PROPFINDPROPFIND /a", "GET /" + strings.Repeat("a", 600),
	} {
		for _, deny := range []bool{true, false} {
			if _, err := Parse(text, deny, Insensitive); err != nil {
				t.Errorf("Parse(%q, deny=%v): %v", text, deny, err)
			}
		}
	}
	if _, err := Parse("GET /"+strings.Repeat("a/", 16)+"**", true, Insensitive); err == nil {
		t.Error("17 segments ending in ** accepted")
	}
}

func TestNew(t *testing.T) {
	r, err := New("GET", "/System/Ping", false, Insensitive)
	if err != nil {
		t.Fatal(err)
	}
	if r.Text != "GET /System/Ping" || r.Method != "GET" || strings.Join(r.Segments, ",") != "System,Ping" {
		t.Fatalf("got %+v", r)
	}
	for _, bad := range [][2]string{{"GET", "System/Ping"}, {"", "/a"}, {"GET ", "/a"}, {"GET", " /a"}, {"GET", "/a "}} {
		if _, err := New(bad[0], bad[1], false, Insensitive); err == nil {
			t.Errorf("New(%q, %q) accepted", bad[0], bad[1])
		}
	}
}

func TestMatch(t *testing.T) {
	a65 := "/" + strings.Repeat("a", 65)
	for _, c := range []struct {
		rule        string
		deny        bool
		pathCase    Case
		match, miss []string
	}{
		{"GET /*", false, Insensitive, []string{"/a", "/0-9a", "/-", a65[:65]}, []string{"/a/b", a65, "/a_b", "/_"}},
		{"GET /*", true, Insensitive, []string{"/a", a65, "/" + strings.Repeat("a", 511), "/a_b", "/_"}, []string{"/a/b"}},
		{"GET /Auth/**", true, Insensitive, []string{"/Auth", "/Auth/Keys", "/auth/keys/x", "/AUTH/a/b/c/d"},
			[]string{"/Authx", "/Au", "/x/Auth"}},
		{"GET /**", true, Insensitive, []string{"/anything/at/all"}, nil},
		{"GET /Sessions/*/**", true, Insensitive, []string{"/Sessions/abc", "/sessions/abc/Viewing", "/Sessions/a/b/c",
			"/Sessions/a_b", "/Sessions/_/x"}, []string{"/Sessions"}},
		{"GET " + strings.Repeat("/a", 15) + "/**", true, Insensitive, []string{strings.Repeat("/a", 16), strings.Repeat("/a", 15)},
			[]string{strings.Repeat("/a", 14)}},
		{"GET /Sessions/*", true, Insensitive, []string{"/Sessions/a_b"}, []string{"/Sessions", "/Sessions/a/b", "/Session/a"}},
		{"GET /Sessions", false, Insensitive, []string{"/sessions", "/SESSIONS"}, []string{"/session", "/sessions/x"}},
		{"GET /sessions", false, Insensitive, []string{"/SESSIONS"}, nil},
		{"GET /Sessions", false, Sensitive, []string{"/Sessions"}, []string{"/sessions", "/SESSIONS", "/SessionS"}},
		{"GET /Auth/**", true, Sensitive, nil, []string{"/auth/keys"}},
		{"GET /Items/*/Similar", false, Insensitive, []string{"/items/AbC-1/SIMILAR"},
			[]string{"/items/AbC_1/Similar", "/items" + a65 + "/Similar"}},
	} {
		r := mustRule(t, c.rule, c.deny, c.pathCase)
		for _, target := range c.match {
			if !r.Match(Fold(segs(target), c.pathCase)) {
				t.Errorf("%q deny=%v case=%v should match %.80q", c.rule, c.deny, c.pathCase, target)
			}
		}
		for _, target := range c.miss {
			if r.Match(Fold(segs(target), c.pathCase)) {
				t.Errorf("%q deny=%v case=%v should not match %.80q", c.rule, c.deny, c.pathCase, target)
			}
		}
	}
}

func TestRebuildRuleCase(t *testing.T) {
	for _, c := range []struct{ rule, target, want string }{
		{"GET /System/Ping", "/SyStEm/pInG", "/System/Ping"},
		{"GET /Items/*/Similar", "/items/AbC-1/SIMILAR", "/Items/AbC-1/Similar"},
	} {
		if got := mustRule(t, c.rule, false, Insensitive).Rebuild(segs(c.target)); got != c.want {
			t.Errorf("Rebuild(%q) = %q", c.target, got)
		}
	}
}

func TestCovers(t *testing.T) {
	covered := [][2]string{
		{"GET /Auth/**", "GET /Auth/Keys"}, {"GET /Auth/**", "GET /auth/keys"}, {"GET /*/Keys", "GET /Auth/Keys"},
		{"GET /Users/**", "GET /Users/*/Images/Primary"}, {"GET /**", "GET /Sessions"}, {"GET /*", "GET /*"},
		{"GET /*/*", "GET /Users/*"}, {"GET /Sessions/*/**", "GET /Sessions/*/Viewing"},
		{"GET /System/Info/**", "GET /System/*"}, {"GET /*", "GET /" + strings.Repeat("a", 64)},
		{"GET /x/*/**", "GET /x/y"}, {"GET /x/**", "GET /X"}, {"GET /x/*", "GET /x/*"}, {"GET /x/ab", "GET /x/*"},
		{"GET /x/" + strings.Repeat("a", 64), "GET /x/*"}, {"GET /x/a-b", "GET /x/*"}, {"GET /*/*", "GET /*/a_b"},
		{"GET /*", "GET /a_b"}, {"GET /*", "GET /" + strings.Repeat("a", 65)}, {"GET /*", "GET /_"},
		{"GET /*", "GET /" + strings.Repeat("a", 511)}, {"GET /Sessions/*/**", "GET /Sessions/a_b/Viewing"},
		{"GET /Sessions/*/**", "GET /Sessions/" + strings.Repeat("a", 65) + "/Playing"},
		{"GET /Sessions/*/**", "GET /sessions/A_B"}, {"GET /x/*/y", "GET /x/-_-/y"},
		{"GET /Users/**", "GET /Users/x_y/Items"},
	}
	for _, c := range covered {
		d, a := mustRule(t, c[0], true, Insensitive), mustRule(t, c[1], false, Insensitive)
		if !d.Covers(a) {
			t.Errorf("%q should cover %q", c[0], c[1][:min(len(c[1]), 40)])
		}
	}
	clear := [][2]string{
		{"GET /x/*/**", "GET /x"}, {"GET /x/*", "GET /x/y/z"}, {"GET /x/y", "GET /x/*/z"}, {"GET /x/a_b", "GET /x/*"},
		{"GET /x/" + strings.Repeat("a", 65), "GET /x/*"}, {"GET /x/_", "GET /x/*"}, {"GET /x/*", "GET /y/*"},
		{"GET /Sessions/*/**", "GET /Sessions"}, {"GET /Auth/**", "GET /Sessions"},
	}
	for _, c := range clear {
		d, a := mustRule(t, c[0], true, Insensitive), mustRule(t, c[1], false, Insensitive)
		if d.Covers(a) {
			t.Errorf("%q should leave %q clear", c[0], c[1])
		}
	}
}

func TestCoversPathCase(t *testing.T) {
	d := mustRule(t, "GET /Auth/**", true, Sensitive)
	if d.Covers(mustRule(t, "GET /auth/keys", false, Sensitive)) {
		t.Error("sensitive deny covered another case")
	}
	if !d.Covers(mustRule(t, "GET /Auth/Keys", false, Sensitive)) {
		t.Error("sensitive deny missed its own case")
	}
	if !d.Covers(mustRule(t, "GET /*/Keys", false, Sensitive)) {
		t.Error("sensitive deny missed a star route")
	}
}

func TestStarSegment(t *testing.T) {
	for _, s := range []string{"a", "A-z", strings.Repeat("9", 64), "-"} {
		if !StarSegment(s) {
			t.Errorf("%q", s)
		}
	}
	for _, s := range []string{"", "_", "a_b", strings.Repeat("a", 65), "a.b", "\u00e9"} {
		if StarSegment(s) {
			t.Errorf("%q", s)
		}
	}
}

func TestKnownMethods(t *testing.T) {
	for _, m := range []string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"} {
		if !KnownMethod(m) {
			t.Errorf("%s unknown", m)
		}
	}
	for _, m := range []string{"TRACE", "CONNECT", "get", "", "GET ", " GET", "PROPFIND", "GETS"} {
		if KnownMethod(m) {
			t.Errorf("%q known", m)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"GET /Auth/**", "GET /Sessions/*/**", "GET /a/*/b", "GET /", "GET //a", "GET /a**",
		"GET /*", "POST /x"} {
		f.Add(s, true)
		f.Add(s, false)
	}
	f.Fuzz(func(t *testing.T, text string, deny bool) {
		r, err := Parse(text, deny, Insensitive)
		if err != nil {
			return
		}
		if r.Text != text {
			t.Fatalf("Text %q != %q", r.Text, text)
		}
		if len(r.Segments) == 0 || len(r.Segments) > MaxSegments {
			t.Fatalf("segments %d", len(r.Segments))
		}
		for i, s := range r.Segments {
			if s == "**" && (!deny || i != len(r.Segments)-1) {
				t.Fatalf("misplaced **")
			}
		}
		if !deny {
			// a route matches the path it rebuilds, so the forwarded path is one the rule allowed
			req := make([]string, len(r.Segments))
			for i, s := range r.Segments {
				if s == "*" {
					req[i] = "x"
				} else {
					req[i] = s
				}
			}
			if !r.Match(Fold(req, Insensitive)) {
				t.Fatalf("route does not match its own path")
			}
			if r.Rebuild(req) != "/"+strings.Join(req, "/") {
				t.Fatalf("rebuild changed the path")
			}
		}
	})
}
