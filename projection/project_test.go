package projection

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

const canary = "CANARY-6f1d0c2a-secret"

// widgets is a test list reply: two kept scalars, a kept array, a kept object and two secret-bearing fields
// (a token and a url carrying a passkey), indented with every whitespace byte JSON allows
var widgets = "[\r\n\t{\n  \"id\" : 7,\n  \"token\": \"" + canary + "\",\n  \"name\": \"w<1>&amp;\",\n" +
	"  \"link\": \"https://host.test/a?passkey=" + canary + "&x=1\",\n  \"tags\": [ 1 , \"t\" ],\n" +
	"  \"meta\": { \"k\": [ ], \"v\": { } }\n },\n {\"id\":8,\"name\":\"\\u00e9\\/\",\"tags\":[],\"meta\":null,\"token\":\"" +
	canary + "\"}\n]\n"

func project(t *testing.T, body string, paths ...string) (string, []string) {
	t.Helper()
	out, missing, err := mustParse(t, paths...).Project([]byte(body))
	if err != nil {
		t.Fatalf("%q: %v", body, err.Reason)
	}
	return string(out), missing
}

func assertReason(t *testing.T, body, reason string, paths ...string) {
	t.Helper()
	out, missing, err := mustParse(t, paths...).Project([]byte(body))
	if err == nil {
		t.Errorf("%q accepted: %q", body, out)
		return
	}
	if err.Reason != reason {
		t.Errorf("%q: reason %s, want %s", body, err.Reason, reason)
	}
	if out != nil || missing != nil {
		t.Errorf("%q: output %q missing %q beside an error", body, out, missing)
	}
}

func TestProject(t *testing.T) {
	out, missing := project(t, widgets, "[].id", "[].name", "[].tags", "[].meta")
	want := `[{"id":7,"name":"w<1>&amp;","tags":[1,"t"],"meta":{"k":[],"v":{}}},{"id":8,"name":"\u00e9\/","tags":[],"meta":null}]`
	if out != want || len(missing) != 0 {
		t.Errorf("%s\n%q", out, missing)
	}
	if strings.Contains(out, "CANARY") || strings.Contains(out, "passkey") || strings.Contains(out, "token") {
		t.Errorf("leak: %s", out)
	}
}

func TestProjectKeepAll(t *testing.T) {
	out, _ := project(t, widgets, "[].id", "[].token", "[].name", "[].link", "[].tags", "[].meta")
	var compact bytes.Buffer
	inString := false
	for i := 0; i < len(widgets); i++ {
		c := widgets[i]
		if inString {
			compact.WriteByte(c)
			if c == '\\' {
				i++
				compact.WriteByte(widgets[i])
			} else if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
		case '"':
			inString = true
			compact.WriteByte(c)
		default:
			compact.WriteByte(c)
		}
	}
	if out != compact.String() {
		t.Errorf("%s\n%s", out, compact.String())
	}
	if !strings.Contains(out, canary) {
		t.Error("a kept secret is dropped")
	}
}

func TestProjectScalarText(t *testing.T) {
	for _, n := range []string{"0", "-0", "1.0", "1.50", "1E+2", "1e-2", "1E2", "-0.0e0", "12345678901234567890123",
		"0.30000000000000004", "1e400", "-1e-400", "9007199254740993", "123456789.123456789123456789", "5e-324", `""`} {
		out, _ := project(t, `[{"n":`+n+`,"s":1}]`, "[].n")
		if out != `[{"n":`+n+`}]` {
			t.Errorf("%s: %s", n, out)
		}
	}
}

func TestProjectKeptContainers(t *testing.T) {
	out, _ := project(t, `{"keep": { "a" : [ 1 , { "\u0062" : "x y" } ] , "c" : { } , "d":[ ] }, "drop": 1}`, "keep")
	if out != `{"keep":{"a":[1,{"\u0062":"x y"}],"c":{},"d":[]}}` {
		t.Errorf("%s", out)
	}
}

func TestProjectNestedPaths(t *testing.T) {
	body := `{"a":{"b":{"c":1,"x":2},"y":3},"z":[{"q":[{"r":1,"s":2}],"t":0}]}`
	for _, c := range []struct {
		paths []string
		want  string
	}{
		{[]string{"a.b.c"}, `{"a":{"b":{"c":1}}}`},
		{[]string{"a.b"}, `{"a":{"b":{"c":1,"x":2}}}`},
		{[]string{"a.y", "a.b.x"}, `{"a":{"b":{"x":2},"y":3}}`},
		{[]string{"z[].q[].r"}, `{"z":[{"q":[{"r":1}]}]}`},
		{[]string{"z[].t", "a.y"}, `{"a":{"y":3},"z":[{"t":0}]}`},
	} {
		if out, missing := project(t, body, c.paths...); out != c.want || len(missing) != 0 {
			t.Errorf("%q: %s %q", c.paths, out, missing)
		}
	}
	out, _ := project(t, `[[{"a":1,"b":2}],[],[{"a":3}]]`, "[][].a")
	if out != `[[{"a":1}],[],[{"a":3}]]` {
		t.Errorf("%s", out)
	}
}

func TestProjectMissingPaths(t *testing.T) {
	var elems []string
	for i := 0; i < 50; i++ {
		elems = append(elems, fmt.Sprintf(`{"id":%d,"other":"x"}`, i))
	}
	body := "[" + strings.Join(elems, ",") + `,{"id":50,"name":"n","url":"u"}]`
	out, missing := project(t, body, "[].id", "[].url", "[].name", "[].size")
	if !strings.HasPrefix(out, `[{"id":0},{"id":1},`) || !strings.HasSuffix(out, `{"id":49},{"id":50,"name":"n","url":"u"}]`) {
		t.Errorf("%s", out)
	}
	if strings.Join(missing, ",") != "[].url,[].name,[].size" {
		t.Errorf("missing %q", missing)
	}
	for _, c := range []struct {
		body    string
		paths   []string
		out     string
		missing string
	}{
		{`{"x":1}`, []string{"a.b.c", "a.d", "x"}, `{"x":1}`, "a.b.c,a.d"},
		{`{"a":{"d":2}}`, []string{"a.b.c", "a.d"}, `{"a":{"d":2}}`, "a.b.c"},
		{`[{"a":{}},{}]`, []string{"[].a.b"}, `[{"a":{}},{}]`, "[].a.b"},
		{`[{}]`, []string{"[].id"}, `[{}]`, "[].id"},
		{`[[{"b":1}],[{"a":2,"b":3}]]`, []string{"[][].a"}, `[[{}],[{"a":2}]]`, "[][].a"},
	} {
		if out, missing := project(t, c.body, c.paths...); out != c.out || strings.Join(missing, ",") != c.missing {
			t.Errorf("%s: %s %q", c.body, out, missing)
		}
	}
}

func TestProjectEmptyList(t *testing.T) {
	for _, body := range []string{"[]", " [ ] ", "[\n]"} {
		if out, missing := project(t, body, "[].id"); out != "[]" || missing != nil {
			t.Errorf("%q: %s %q", body, out, missing)
		}
	}
}

// a name written with escapes matches the kept name it spells, and only that one
func TestProjectExactNames(t *testing.T) {
	for _, c := range []struct {
		name string
		kept bool
	}{
		{`\u0069\u0064`, true}, {`\u0069d`, true}, {`i\u0064`, true}, {`ID`, false}, {`Id`, false}, {`id `, false}, {` id`, false},
		{`id\u0000`, false}, {`ｉｄ`, false}, {`id\n`, false}, {`\u0049\u0064`, false}, {`\u0069\u0044`, false},
		{`\u0069\u0064\u0000`, false}, {`\u0000\u0069\u0064`, false}, {`\u0069\u200d\u0064`, false}, {`i\\u0064`, false},
		{`\u0069\/d`, false},
	} {
		out, missing := project(t, `[{"`+c.name+`":"`+canary+`"}]`, "[].id")
		want, absent := `[{}]`, "[].id"
		if c.kept {
			want, absent = `[{"id":"`+canary+`"}]`, ""
		}
		if out != want || strings.Join(missing, ",") != absent {
			t.Errorf("%s: %s %q", c.name, out, missing)
		}
	}
}

func TestProjectBOM(t *testing.T) {
	assertReason(t, "\xef\xbb\xbf[]", ReasonBOM, "[].id")
	assertReason(t, "\xef\xbb\xbf", ReasonBOM, "[].id")
	// a BOM after leading whitespace is no whitespace JSON allows
	assertReason(t, " \xef\xbb\xbf[]", ReasonSyntax, "[].id")
}

func TestProjectInvalidUTF8(t *testing.T) {
	for _, body := range []string{"[{\"id\":\"\xff\"}]", "[{\"x\":\"\xc3\"}]", "[{\"\xe9\":1}]", "[{\"id\":\"\xed\xa0\x80\"}]",
		"[{\"id\":\"\xc0\xaf\"}]", "[]\xff", "[\xff]", "[{\"id\":\"\xf4\x90\x80\x80\"}]",
		"[{\"id\":\"\xf8\x87\x9f\x98\x80\"}]"} {
		assertReason(t, body, ReasonUTF8, "[].id")
	}
}

func TestProjectTrailingData(t *testing.T) {
	for _, body := range []string{"[] x", "[]]", "[][]", "[]\x00", "[] {}", "[],", `[]"`, "[]\n\n1"} {
		assertReason(t, body, ReasonTrailing, "[].id")
	}
}

func TestProjectNonFiniteNumbers(t *testing.T) {
	for _, v := range []string{"NaN", "Infinity", "-Infinity"} {
		for _, body := range []string{`[{"id":` + v + `}]`, `[{"x":` + v + `}]`, `[{"x":[1,` + v + `]}]`, v} {
			assertReason(t, body, ReasonNonFinite, "[].id")
		}
	}
}

func TestProjectBadSyntax(t *testing.T) {
	for _, body := range []string{"\n", "]", "{", "[{", `[{"id":1,`, `['x']`, `[1.]`, `[.5]`, `[+1]`, `[1e]`, `[1e+]`, `[-]`, `[nul]`, `[truex]`, `[inf]`, `[-inf]`, `[{"id":"a` + "\t" + `"}]`,
		`[{"id":"a` + "\n" + `"}]`, "[\"\x1f\"]", `["\u12G4"]`, `["\u12"]`, `["\U0041"]`, `["abc]`, `[,1]`,
		`[{"id" 1}]`, `[{"id"::1}]`, `[{"id":1 "x":2}]`, `[// c` + "\n" + `]`, `[/* c */]`, "[\v]",
		"[ ]", `[{"id":`, `{"a"}`, `{"a":}`, `{:1}`, `{"a":1,,"b":2}`, `[1 2]`, `["a" "b"]`, `[-01]`,
		`[0x10]`, `[1_000]`, `[Infinit]`, `{"id":1]`, `[{"id":1]}`, `[[}]`, `"`, `"\`, `[{"x":- 1}]`,
		`[{"x":1 .5}]`, `[{"x":1e 5}]`, `[{"x":1.e5}]`, `[{"x":--1}]`, `[{"x":1ee5}]`, "[{\"a\x01\":1}]", `[{"x":t rue}]`,
		`[{"x":"a"b"}]`, `[{"x"` + "\x00" + `:1}]`} {
		if _, _, err := mustParse(t, "[].id").Project([]byte(body)); err == nil {
			t.Errorf("%q accepted", body)
		}
		if err := Check([]byte(body)); err == nil || err.Reason != ReasonSyntax {
			t.Errorf("%q: %+v", body, err)
		}
	}
	for _, body := range []string{"", " ", "[", `[{"x":[1,]}]`, `[{id:1}]`, `[{"x":01}]`, `[{"x":"\x"}]`, "[\f]", `[{"id":1}`,
		`[{"x":nan}]`, `[{"x":1,}]`, `[{"x":tru}]`} {
		assertReason(t, body, ReasonSyntax, "[].id")
	}
}

func TestProjectLoneSurrogate(t *testing.T) {
	for _, s := range []string{`"\ud800"`, `"\udc00"`, `"\udbff"`, `"\ud800\u0041"`, `"\ud800x"`, `"\ud800\ud800"`,
		`"\udc00\ud800"`, `"a\uDFFFb"`, `"\udbff\ue000"`, `"\uD83D"`} {
		assertReason(t, `[{"id":`+s+`}]`, ReasonSurrogate, "[].id")
		assertReason(t, `[{"x":`+s+`}]`, ReasonSurrogate, "[].id")
		assertReason(t, `[{`+s+`:1}]`, ReasonSurrogate, "[].id")
	}
}

func nest(n int, inner string) string {
	return strings.Repeat("[", n) + inner + strings.Repeat("]", n)
}

func TestProjectDepthLimit(t *testing.T) {
	// every open array and object counts, the top-level one first
	for _, c := range []struct {
		body  string
		paths []string
		ok    bool
	}{
		{`{"x":` + nest(MaxDepth-1, "") + `}`, []string{"id"}, true},
		{`{"x":` + nest(MaxDepth, "") + `}`, []string{"id"}, false},
		{`[{"x":` + nest(MaxDepth-2, "1") + `}]`, []string{"[].id"}, true},
		{`[{"x":` + nest(MaxDepth-1, "1") + `}]`, []string{"[].id"}, false},
		{`[{"id":` + nest(MaxDepth-2, "") + `}]`, []string{"[].id"}, true},
		{`[{"id":` + nest(MaxDepth-1, "") + `}]`, []string{"[].id"}, false},
		{`[{"x":` + strings.Repeat(`{"a":`, MaxDepth-2) + "1" + strings.Repeat("}", MaxDepth-2) + `}]`, []string{"[].id"}, true},
		{`[{"x":` + strings.Repeat(`{"a":`, MaxDepth-1) + "1" + strings.Repeat("}", MaxDepth-1) + `}]`, []string{"[].id"}, false},
		{`[{"x":` + strings.Repeat(`[{"a":`, 20) + "1" + strings.Repeat("}]", 20) + `}]`, []string{"[].id"}, false},
		{`{"x":` + strings.Repeat("[", 100000) + `}`, []string{"id"}, false},
		{`[[{"a":` + nest(MaxDepth-3, "") + `}]]`, []string{"[][].a"}, true},
		{`[[{"a":` + nest(MaxDepth-2, "") + `}]]`, []string{"[][].a"}, false},
	} {
		_, _, err := mustParse(t, c.paths...).Project([]byte(c.body))
		if c.ok && err != nil || !c.ok && (err == nil || err.Reason != ReasonDepth) {
			t.Errorf("%.80s: %v", c.body, err)
		}
	}
}

func TestProjectDuplicateKeys(t *testing.T) {
	many := func(dup string) string {
		var b strings.Builder
		b.WriteString("{")
		for i := 0; i < 40; i++ {
			fmt.Fprintf(&b, `"k%02d":%d,`, i, i)
		}
		b.WriteString(dup + `:0}`)
		return b.String()
	}
	for _, c := range []struct {
		body  string
		paths []string
	}{
		{`{"a":1,"a":2}`, []string{"a"}},
		{`{"a":1,"b":2,"b":3}`, []string{"a"}},
		{`[{"id":1,"id":2}]`, []string{"[].id"}},
		{`[{"id":1},{"x":1,"x":1}]`, []string{"[].id"}},
		{`[{"id":{"a":1,"a":1}}]`, []string{"[].id"}},
		{`[{"m":{"a":1,"a":1}}]`, []string{"[].id"}},
		{`[{"m":[[{"q":{"z":0,"z":0}}]]}]`, []string{"[].id"}},
		{`[{"id":1,"\u0069d":2}]`, []string{"[].id"}},
		{`[{"x":1,"\u0078":2}]`, []string{"[].id"}},
		{`[{"\/":1,"/":2}]`, []string{"[].id"}},
		{`[{"é":1,"\u00e9":2}]`, []string{"[].id"}},
		{`[{"😀":1,"\ud83d\ude00":2}]`, []string{"[].id"}},
		{`[{"":1,"":2}]`, []string{"[].id"}},
		{`[{"a\"":1,"a\"":2}]`, []string{"[].a"}},
		{`[{"a\"":1,"a\u0022":2}]`, []string{"[].a"}},
		{`[` + many(`"k17"`) + `]`, []string{"[].id"}},
		{`[` + many(`"k\u0030\u0030"`) + `]`, []string{"[].k00"}},
		{`{"a":{"b":{"c":1,"c":2}}}`, []string{"a.b.c"}},
		{`{"a":{"b":1},"a":{"c":1}}`, []string{"a.b", "a.c"}},
	} {
		assertReason(t, c.body, ReasonDuplicate, c.paths...)
	}
	out, _ := project(t, `[`+many(`"k40"`)+`,{"k":1,"K":2,"k ":3}]`, "[].k39", "[].K")
	if !strings.HasPrefix(out, `[{"k39":39},{"K":2}]`) {
		t.Errorf("%s", out)
	}
	out, missing := project(t, `[{"\"":1,"a\"":2,"\"a":3,"a":4}]`, "[].a")
	if out != `[{"a":4}]` || missing != nil {
		t.Errorf("%s %q", out, missing)
	}
}

func TestProjectDuplicateKeysSortThreshold(t *testing.T) {
	members := func(n int) string {
		var b []string
		for i := 0; i < n; i++ {
			b = append(b, fmt.Sprintf(`"m%d":%d`, i, i))
		}
		return strings.Join(b, ",")
	}
	for n := 1; n <= 12; n++ {
		if out, _ := project(t, `[{`+members(n)+`}]`, "[].m0"); out != `[{"m0":0}]` {
			t.Errorf("%d members: %s", n, out)
		}
		for _, d := range []string{`"m0"`, fmt.Sprintf(`"m%d"`, n-1), `"m\u0030"`} {
			assertReason(t, `[{`+members(n)+`,`+d+`:1}]`, ReasonDuplicate, "[].m0")
		}
	}
}

func TestProjectConcurrent(t *testing.T) {
	s := mustParse(t, "[].id", "[].name", "[].size")
	done := make(chan string, 16)
	for i := 0; i < 16; i++ {
		go func(i int) {
			var out string
			for j := 0; j < 200; j++ {
				body := fmt.Sprintf(`[{"id":%d,"x":1},{"name":"n%d","id":%d}]`, i, j, j)
				got, missing, err := s.Project([]byte(body))
				want := fmt.Sprintf(`[{"id":%d},{"name":"n%d","id":%d}]`, i, j, j)
				if err != nil || string(got) != want || strings.Join(missing, ",") != "[].name,[].size" {
					out = fmt.Sprintf("%s %q %v", got, missing, err)
				}
			}
			done <- out
		}(i)
	}
	for i := 0; i < 16; i++ {
		if msg := <-done; msg != "" {
			t.Error(msg)
		}
	}
}
