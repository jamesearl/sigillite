package projection

import (
	"bytes"
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const secret = "SECRET-91c4"

// escSecret is the canary written with every byte a unicode escape
var escSecret = func() string {
	var b strings.Builder
	for _, c := range secret {
		fmt.Fprintf(&b, "\\u%04x", c)
	}
	return b.String()
}()

type attack struct {
	body  string
	paths []string
}

var (
	listKeep  = []string{"[].id", "[].name", "[].tags"}
	treeKeep  = []string{"a.b", "a.c[].d", "e"}
	deepKeep  = []string{"[][].x", "[][].y.z"}
	dashKeep  = []string{"[].a-b", "[].a_b", "[].A"}
	maxedKeep = []string{"a[].b[].c.d", "a[].b[].e"}
)

// the attack corpus holds replies that hide a canary in every place a projector could mistake for a kept one; the
// canary is only ever in a member the keep-list drops, so an accepted reply's output must hold no byte of it,
// escaped or not, and must equal the reference built from encoding/json's tokens byte for byte
var attacks = []attack{
	// names a byte away from a kept one
	{`[{"id":1,"id\u0000":"S","Id":"S","ID":"S","i\u0064 ":"S","\u0069\u0064\u200b":"S","i\u0307d":"S","\uff49\uff44":"S",` +
		`"\u0130d":"S","id\t":"S"," id":"S","name":"n","names":"S","nam":"S","name_":"S","name-":"S","namE":"S"}]`, listKeep},
	// names with the path grammar's own bytes
	{`[{"id.x":"S","[].id":"S","id[]":"S",".id":"S","[]":"S","[":"S","tags[]":"S","name.":"S","id":2}]`, listKeep},
	{`{"a.b":"S","a[].d":"S","a.c":"S","a":{"b":1,"c.d":"S","c[]":"S","c":[{"d":2,"d.":"S"}]},"e":3,"e.":"S"}`, treeKeep},
	// kept names deeper inside dropped values, and dropped names inside kept ones' siblings
	{`[{"x":{"id":"S","name":"S","tags":["S"]},"y":[{"id":"S"},[{"name":"S"}]],"id":1,"z":[[{"tags":"S"}]]}]`, listKeep},
	{`{"x":{"a":{"b":"S"},"e":"S"},"a":{"b":{"k":1},"x":{"b":"S"},"c":[{"d":[1],"q":{"d":"S"}}]},"e":{"a":1},"S":{"e":"S"}}`, treeKeep},
	{`[{"x":["id","S"]},{"x":{"id":"S"}},{"x":[{"id":"S"}]}]`, listKeep},
	// a dropped string spelling out json, with escaped quotes
	{`[{"x":"\",\"id\":\"S\",\"name\":\"S","id":1,"y":"\u0022,\u0022id\u0022:\u0022S"}]`, listKeep},
	{`[{"id\":\"S":1,"name\\":"S","\\name":"S","tags\"":"S","id":3}]`, listKeep},
	// mixed element types inside a kept array are kept whole; outside it they are dropped
	{`[{"tags":[1,"t",null,true,false,{"k":[]},[[]],-0,1e400],"x":[1,"S",{"S":"S"},[["S"]]],"id":4}]`, listKeep},
	{`[[{"x":1,"y":{"z":2,"w":"S"},"S":"S"}],[],[{"y":{}}],[{"x":[{"k":1}],"y":{"z":{"k":"v"},"z ":"S","Z":"S"},"X":"S"}]]`, deepKeep},
	// empty containers at every position
	{`[{},{"id":{}},{"id":[]},{"tags":{}},{"name":[],"S":{}}]`, listKeep},
	{`{"a":{"c":[]},"S":[]}`, treeKeep},
	{`{"a":{"c":[{}]},"S":{}}`, treeKeep},
	{`[[],[{}],[{"y":{}}]]`, deepKeep},
	// names that differ only in dash, underscore and case
	{`[{"a-b":1,"a_b":2,"A":3,"a":"S","ab":"S","a--b":"S","A-b":"S","a_B":"S"}]`, dashKeep},
	// a path at the step cap through nested lists
	{`{"a":[{"b":[{"c":{"d":1,"S":"S"},"e":2,"S":"S"}],"S":"S"}],"S":"S"}`, maxedKeep},
	// the canary escaped in a dropped member name and value
	{`[{"` + escSecret + `":"` + escSecret + `","id":5}]`, listKeep},
	// every escape class in dropped names, dropped values and kept values
	{`[{"name":"\u0000\u001f\u007f\u0080\u07ff\u0800\ufffd\ufffe\uffff\ud800\udc00\udbff\udfff\uAbCd\"\\\/\b\f\n\r\t",` +
		`"\u0000":"S","\/":"S","\"":"S","\\":"S","\b\f\n\r\t":"S","\ud83d\ude00":"S","x":"\u0000S\/S\"S"}]`, listKeep},
	// numbers a float round-trip would change, kept and dropped
	{`[{"id":-0,"x":-0.0},{"id":1E400,"x":-1e-400},{"id":9007199254740993,"x":9007199254740993},` +
		`{"id":0.1000000000000000055511151231257827,"x":1e+0},{"id":123456789012345678901234567890,"x":1.0},` +
		`{"id":2.2250738585072011e-308,"x":5e-324},{"id":1.7976931348623157e308,"x":-0e-0},{"id":0e0,"x":10E+01}]`, listKeep},
	// whitespace JSON allows, everywhere it may stand
	{" \t\r\n[ \t\r\n{ \t\r\n\"id\" \t\r\n: \t\r\n1 \t\r\n, \t\r\n\"S\" \t\r\n: \t\r\n[ \t\r\n\"S\" \t\r\n] \t\r\n} \t\r\n] \t\r\n",
		listKeep},
}

func decodeAny(data []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	return v, dec.Decode(&v) == nil && !dec.More()
}

func leakFree(v any) bool {
	switch x := v.(type) {
	case string:
		return !strings.Contains(x, secret)
	case []any:
		for _, e := range x {
			if !leakFree(e) {
				return false
			}
		}
	case map[string]any:
		for k, e := range x {
			if !leakFree(k) || !leakFree(e) {
				return false
			}
		}
	}
	return true
}

func TestProjectAttacks(t *testing.T) {
	carriers := 0
	for _, a := range attacks {
		body := []byte(strings.ReplaceAll(a.body, `"S"`, `"`+secret+`"`))
		if decoded, ok := decodeAny(body); !ok {
			t.Fatalf("%s", body)
		} else if !leakFree(decoded) {
			carriers++
		}
		if v, ok := strictDecode(body); !ok || v == nil || loneSurrogate(body) {
			t.Fatalf("not a reply the reference takes: %s", body)
		}
		out, _, err := mustParse(t, a.paths...).Project(body)
		if err != nil {
			t.Errorf("%s: %s", body, err.Reason)
			continue
		}
		if exact := rawReference(body, a.paths); !bytes.Equal(out, exact) {
			t.Errorf("%s:\n got %s\nwant %s", body, out, exact)
		}
		decoded, ok := decodeAny(out)
		if !ok || !leakFree(decoded) || bytes.Contains(out, []byte(secret)) ||
			bytes.Contains(out, []byte(escSecret)) {
			t.Errorf("leak: %s", out)
		}
	}
	// all but the empty-container and number bodies of deepKeep and listKeep carry the canary
	if carriers != len(attacks)-2 {
		t.Errorf("%d of %d attack bodies carry the canary", carriers, len(attacks))
	}
}

func TestProjectEscapes(t *testing.T) {
	var classes []string
	for c := 0; c < 0x20; c++ {
		classes = append(classes, fmt.Sprintf("\\u%04x", c), fmt.Sprintf("\\u%04X", c))
	}
	classes = append(classes, `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, "\\u007f", "\\u0080", "\\u07ff", "\\u0800",
		"\\ufeff", "\\u2028", "\\u2029", "\\ufffd", "\\ufffe", "\\uffff", "\\ud800\\udc00", "\\udbff\\udfff", "\\uD83D\\uDE00",
		"\\uAbCd", "\\u0022", "\\u005c", "\\u002f", "\x7f", "\u2028", "\U0010ffff")
	for _, c := range classes {
		token := `"a` + c + `b"`
		body := `[{"id":` + token + `,"x":` + token + `,` + token + `:1}]`
		out, missing, err := mustParse(t, "[].id").Project([]byte(body))
		if err != nil || string(out) != `[{"id":`+token+`}]` || missing != nil {
			t.Errorf("%s: %s %q %v", c, out, missing, err)
		}
	}
}

func TestProjectBadWhitespace(t *testing.T) {
	for _, ws := range []string{"\f", "\v", "\x00", "\x1c", "\u00a0", "\u2028", "\u2029", "\ufeff", "\u3000", "\u0085",
		"\u200b", "/**/", "//\n", "#\n", "<!-- -->"} {
		for _, body := range []string{
			`[` + ws + `{"id":1}]`, `[{` + ws + `"id":1}]`, `[{"id"` + ws + `:1}]`, `[{"id":` + ws + `1}]`, `[{"id":1` + ws + `}]`,
			`[{"id":1}` + ws + `]`, ws + `[]`, `[{"x":tr` + ws + `ue,"id":1}]`, `[{"x":1` + ws + `.5,"id":1}]`,
		} {
			if out, _, err := mustParse(t, "[].id").Project([]byte(body)); err == nil {
				t.Errorf("%q accepted: %s", body, out)
			}
		}
	}
	// the same bytes inside a string are its value
	for _, ws := range []string{"\x7f", "\u00a0", "\u2028", "\u2029", "\ufeff", "/**/", "//", "#"} {
		if out, _ := project(t, `[{"id":"`+ws+`","x":"`+ws+`"}]`, "[].id"); out != `[{"id":"`+ws+`"}]` {
			t.Errorf("%q: %s", ws, out)
		}
	}
}

func TestProjectTypeConfusion(t *testing.T) {
	for _, c := range []attack{
		{`[{"id":1},[{"id":"S"}]]`, listKeep}, {`[[{"id":"S"}]]`, listKeep}, {`{"0":{"id":"S"}}`, listKeep},
		{`[{"id":1},"S"]`, listKeep}, {`[{"id":1},1]`, listKeep}, {`[{"id":1},true]`, listKeep}, {`[{"id":1},{},null]`, listKeep},
		{`"x"`, listKeep}, {`7`, listKeep}, {`null`, listKeep}, {`true`, treeKeep}, {`[{"e":1}]`, treeKeep},
		{`[]`, treeKeep}, {`{"a":[{"b":1}]}`, treeKeep}, {`{"a":{"c":{"d":"S"}}}`, treeKeep}, {`{"a":{"c":[[{"d":"S"}]]}}`, treeKeep},
		{`{"a":{"c":["S"]}}`, treeKeep}, {`{"a":{"c":[{"d":1},null]}}`, treeKeep}, {`{"a":"S"}`, treeKeep}, {`{"a":null}`, treeKeep},
		{`{"a":[]}`, treeKeep}, {`[{"x":1}]`, deepKeep}, {`[["S"]]`, deepKeep}, {`[[{"y":[]}]]`, deepKeep}, {`[[{"y":"S"}]]`, deepKeep},
		{`[[{"y":null}]]`, deepKeep}, {`{"a":[{"b":{"c":{}}}]}`, maxedKeep}, {`{"a":[{"b":[{"c":[]}]}]}`, maxedKeep},
		{`{"a":[{"b":[{"c":{"d":1}},[]]}]}`, maxedKeep},
	} {
		assertReason(t, c.body, ReasonType, c.paths...)
	}
}

func TestProjectMaxLimits(t *testing.T) {
	// 64 paths of 8 steps and 31-byte names, all present: every one kept, nothing missing
	n31 := func(i int) string { return fmt.Sprintf("%s%02d", strings.Repeat("n", MaxName-2), i) }
	var paths []string
	for i := 0; i < MaxPaths; i++ {
		paths = append(paths, fmt.Sprintf("[].%s[].%s.%s.%s.%s.%s", n31(i/16), n31(i/4%4), n31(i%4), n31(0), n31(1), n31(2)))
	}
	s := mustParse(t, paths...)
	chain := func(i int) string {
		return fmt.Sprintf(`{"%s":{"%s":{"%s":%d,"drop":"S"},"drop":"S"},"drop":"S"}`, n31(0), n31(1), n31(2), i)
	}
	var body strings.Builder
	body.WriteString(`[{`)
	for a := 0; a < 4; a++ {
		elem := `{`
		for b := 0; b < 4; b++ {
			elem += `"` + n31(b) + `":{`
			for c := 0; c < 4; c++ {
				elem += `"` + n31(c) + `":` + chain(a*16+b*4+c) + `,`
			}
			elem += `"drop":"S"},`
		}
		elem += `"drop":"S"}`
		body.WriteString(`"` + n31(a) + `":[` + elem + `,` + elem + `],`)
	}
	body.WriteString(`"drop":"S"}]`)
	out, missing, err := s.Project([]byte(body.String()))
	if err != nil || missing != nil || strings.Contains(string(out), "drop") {
		t.Fatalf("%v %q %s", err, missing, out)
	}
	if exact := rawReference([]byte(body.String()), paths); !bytes.Equal(out, exact) {
		t.Errorf("%s\n%s", out, exact)
	}
	for i := 0; i < MaxPaths; i++ {
		if !strings.Contains(string(out), fmt.Sprintf(`"%s":%d}`, n31(2), i)) {
			t.Errorf("value %d lost", i)
		}
	}
}

// names builds one object of distinct names, each from name(i), as many as fit in size bytes
func names(size int, name func(i int) string) []byte {
	b := []byte(`[{`)
	for i := 0; ; i++ {
		m := `"` + name(i) + `":0`
		if i > 0 {
			m = "," + m
		}
		if len(b)+len(m)+2 > size {
			break
		}
		b = append(b, m...)
	}
	return append(b, '}', ']')
}

func allocated(t *testing.T, s *Spec, body []byte) uint64 {
	t.Helper()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, _, err := s.Project(body)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("%v", err.Reason)
	}
	return after.TotalAlloc - before.TotalAlloc
}

func TestProjectEscapedNameCost(t *testing.T) {
	const plain = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	two := func(i int) string { return string(plain[i%62]) + string(plain[i/62%62]) + fmt.Sprint(i/3844) }
	// each escaped name is its plain twin with the first byte written as a two-byte escape: one more byte each
	escaped := names(1<<20, func(i int) string { return `\t` + two(i) })
	twins := names(1<<20, func(i int) string { return `tt` + two(i) })
	if len(escaped) != len(twins) {
		t.Fatalf("%d %d", len(escaped), len(twins))
	}
	s := mustParse(t, "[].id")
	e, p := allocated(t, s, escaped), allocated(t, s, twins)
	if e > p+p/8 {
		t.Errorf("escaped names allocate %d bytes, plain ones %d", e, p)
	}
}

func TestProjectTwoEscapedNames(t *testing.T) {
	for _, n := range []int{2, 8, 9, 40} {
		var distinct, equal []string
		for i := 0; i < n; i++ {
			distinct = append(distinct, fmt.Sprintf(`"\u0061%c\n":%d`, 'a'+i, i))
		}
		equal = append(slices.Clone(distinct[:n-1]), fmt.Sprintf(`"a%c\u000a":0`, 'a'+n-2))
		if out, _ := project(t, `[{`+strings.Join(distinct, ",")+`,"id":1}]`, "[].id"); out != `[{"id":1}]` {
			t.Errorf("%d distinct: %s", n, out)
		}
		assertReason(t, `[{`+strings.Join(equal, ",")+`}]`, ReasonDuplicate, "[].id")
	}
}
