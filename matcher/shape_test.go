package matcher

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

const listenShape = `{"type":"object","members":{
  "kind":{"required":true,"shape":{"type":"string","max_bytes":16,"enum":["single","now","bulk"]}},
  "entries":{"required":true,"shape":{"type":"array","min_items":1,"max_items":3,"items":{"type":"object","members":{
    "at":{"required":false,"shape":{"type":"integer","min":0,"max":4102444800}},
    "meta":{"required":true,"shape":{"type":"object","members":{
      "artist":{"required":true,"shape":{"type":"string","min_bytes":1,"max_bytes":32}},
      "title":{"required":true,"shape":{"type":"string","min_bytes":1,"max_bytes":32}},
      "ids":{"required":false,"shape":{"type":"array","max_items":2,"items":{"type":"string","max_bytes":36,"re":"[0-9a-f-]{36}"}}},
      "note":{"required":false,"shape":{"type":"string","max_bytes":8,"nullable":true}},
      "live":{"required":false,"shape":{"type":"boolean"}}
    }}}
  }}}}}}`

// decoded parses src the way config's strict decoder hands a profile over: numbers as json.Number
func decoded(t testing.TB, src string) any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(src))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("%v: %s", err, src)
	}
	return v
}

func anchored(text string) (*regexp.Regexp, error) {
	if _, err := regexp.Compile(text); err != nil {
		return nil, err
	}
	return regexp.Compile(`^(?:` + text + `)$`)
}

func shape(t testing.TB, src string, max int) *Shape {
	t.Helper()
	s, err := ParseShape(decoded(t, src), max, anchored)
	if err != nil {
		t.Fatalf("%v: %s", err, src)
	}
	return s
}

func shapeErr(t testing.TB, src string, max int) string {
	t.Helper()
	_, err := ParseShape(decoded(t, src), max, anchored)
	if err == nil {
		t.Fatalf("accepted %s", src)
	}
	return err.Error()
}

func accepts(t testing.TB, s *Shape, body, want string) {
	t.Helper()
	got, f := s.Match([]byte(body))
	if f != nil || string(got) != want {
		t.Errorf("%s: %s %+v, want %s", body, got, f, want)
	}
}

func refuses(t testing.TB, s *Shape, body string, status int, reason string) {
	t.Helper()
	got, f := s.Match([]byte(body))
	if f == nil || f.Status != status || f.Reason != reason || got != nil {
		t.Errorf("%s: %s %+v, want %d %s", body, got, f, status, reason)
	}
}

const minimalListen = `{"entries":[{"meta":{"artist":"a","title":"t"}}],"kind":"single"}`

func TestShapeClientSpellings(t *testing.T) {
	s := shape(t, listenShape, 8192)
	want := `{"entries":[{"at":1700000000,"meta":{"artist":"Ané & \"Q\"","ids":["0123abcd-0123-4567-89ab-0123456789ab"],` +
		`"live":true,"note":null,"title":"x\\y/\n\u001f"}}],"kind":"single"}`
	for _, body := range []string{
		want,
		" {\n\t\"kind\" : \"single\" ,\r\n \"entries\" : [ { \"meta\" : { \"title\" : \"x\\\\y\\/\\n\\u001F\" , \"note\" : null , " +
			"\"live\" : true , \"ids\" : [ \"0123abcd-0123-4567-89ab-0123456789ab\" ] , \"artist\" : \"An\\u00e9 \\u0026 \\\"Q\\\"\" } , \"at\" : 1700000000 } ] }\n",
		`{"\u006bind":"\u0073ingle","entries":[{"at":1700000000,"meta":{"artist":"An\u00E9 & \"Q\"","ids":["0123abcd-0123-4567-89ab-0123456789ab"],"live":true,"note":null,"title":"x\\y\/\n\u001f"}}]}`,
	} {
		accepts(t, s, body, want)
	}
	accepts(t, s, `{"kind":"bulk","entries":[{"meta":{"artist":"\u00e9\u00e9","title":"\ud83d\ude00","note":"\u0000"}},{"at":0,"meta":{"artist":"b","title":"c","live":false,"ids":[]}}]}`,
		`{"entries":[{"meta":{"artist":"éé","note":"\u0000","title":"😀"}},{"at":0,"meta":{"artist":"b","ids":[],"live":false,"title":"c"}}],"kind":"bulk"}`)
	if s.ContentType() != "application/json" {
		t.Errorf("%q", s.ContentType())
	}
}

func TestShapeWrongTypes(t *testing.T) {
	s := shape(t, listenShape, 8192)
	for _, body := range []string{
		`[]`, `"x"`, `1`, `true`, `null`,
		`{"kind":1,"entries":[{"meta":{"artist":"a","title":"t"}}]}`,
		`{"kind":"single","entries":{"meta":{}}}`,
		`{"kind":"single","entries":[[]]}`,
		`{"kind":"single","entries":[{"at":"1","meta":{"artist":"a","title":"t"}}]}`,
		`{"kind":"single","entries":[{"at":true,"meta":{"artist":"a","title":"t"}}]}`,
		`{"kind":"single","entries":[{"at":null,"meta":{"artist":"a","title":"t"}}]}`,
		`{"kind":"single","entries":[{"meta":{"artist":"a","title":"t","live":"true"}}]}`,
		`{"kind":"single","entries":[{"meta":{"artist":"a","title":"t","ids":[1]}}]}`,
		`{"kind":"single","entries":[{"meta":{"artist":"a","title":"t","note":1}}]}`,
	} {
		refuses(t, s, body, 400, ReasonType)
	}
}

func TestShapeMembers(t *testing.T) {
	s := shape(t, listenShape, 8192)
	for _, body := range []string{
		`{"entries":[{"meta":{"artist":"a","title":"t"}}]}`,
		`{"kind":"single"}`,
		`{"kind":"single","entries":[{"meta":{"artist":"a"}}]}`,
		`{"kind":"single","entries":[{"at":1}]}`,
		`{"kind":"single","entries":[{"meta":{"artist":"a","title":"t"}}],"extra":1}`,
		`{"kind":"single","entries":[{"meta":{"artist":"a","title":"t","Title":"t"}}]}`,
		`{"kind":"single","entries":[{"meta":{"artist":"a","title":"t"},"meta ":{}}]}`,
		`{"Kind":"single","entries":[{"meta":{"artist":"a","title":"t"}}]}`,
		`{}`,
	} {
		refuses(t, s, body, 403, ReasonKeys)
	}
	// optional members may be absent, and a name spelled with escapes is the same name
	accepts(t, s, minimalListen, minimalListen)
	accepts(t, s, `{"\u006b\u0069\u006e\u0064":"single","entries":[{"meta":{"artist":"a","title":"t"}}]}`, minimalListen)
}

func TestShapeStringBounds(t *testing.T) {
	s := shape(t, `{"type":"string","min_bytes":2,"max_bytes":3}`, 64)
	accepts(t, s, `"ab"`, `"ab"`)
	accepts(t, s, `"abc"`, `"abc"`)
	accepts(t, s, `"éa"`, `"éa"`)
	accepts(t, s, `"\u00e9a"`, `"éa"`)
	accepts(t, s, `"\u0000\u0000"`, `"\u0000\u0000"`)
	for _, body := range []string{`"a"`, `""`, `"abcd"`, `"éé"`, `"\u00e9\u00e9"`, `"😀"`} {
		refuses(t, s, body, 403, ReasonValue)
	}
}

func TestShapeEnumAndPattern(t *testing.T) {
	e := shape(t, `{"type":"string","max_bytes":8,"enum":["single","now"]}`, 64)
	accepts(t, e, `"now"`, `"now"`)
	accepts(t, e, `"n\u006fw"`, `"now"`)
	for _, body := range []string{`"Now"`, `"no"`, `"nowx"`, `" now"`, `"singl"`, `""`} {
		refuses(t, e, body, 403, ReasonValue)
	}
	p := shape(t, `{"type":"string","max_bytes":8,"re":"[a-c]{2}"}`, 64)
	accepts(t, p, `"ab"`, `"ab"`)
	for _, body := range []string{`"abc"`, `"xab"`, `"a"`, `"ab\n"`} {
		refuses(t, p, body, 403, ReasonValue)
	}
	nul := shape(t, `{"type":"string","max_bytes":8,"re":"[^\\x00-\\x1f]*"}`, 64)
	accepts(t, nul, `"ok"`, `"ok"`)
	refuses(t, nul, `"a\u0000"`, 403, ReasonValue)
}

func TestShapeIntegers(t *testing.T) {
	r := shape(t, `{"type":"integer","min":-5,"max":7}`, 64)
	for _, body := range []string{`-5`, `0`, `7`, ` 3 `} {
		accepts(t, r, body, strings.TrimSpace(body))
	}
	for _, body := range []string{`-6`, `8`, `99999999999999999999999`} {
		refuses(t, r, body, 403, ReasonValue)
	}
	for _, body := range []string{`1.0`, `1e2`, `1E2`, `-0`, `0.5`, `-0.0`, `7e0`, `1e-1`} {
		refuses(t, r, body, 400, ReasonType)
	}
	edges := shape(t, `{"type":"integer","min":-9223372036854775808,"max":9223372036854775807}`, 64)
	accepts(t, edges, `-9223372036854775808`, `-9223372036854775808`)
	accepts(t, edges, `9223372036854775807`, `9223372036854775807`)
	refuses(t, edges, `9223372036854775808`, 403, ReasonValue)
	refuses(t, edges, `-9223372036854775809`, 403, ReasonValue)
}

func TestShapeArrayItemCounts(t *testing.T) {
	s := shape(t, `{"type":"array","min_items":2,"max_items":4,"items":{"type":"boolean"}}`, 64)
	accepts(t, s, `[true,false]`, `[true,false]`)
	accepts(t, s, `[ true , false , true , false ]`, `[true,false,true,false]`)
	for _, body := range []string{`[]`, `[true]`, `[true,true,true,true,true]`} {
		refuses(t, s, body, 403, ReasonValue)
	}
	empty := shape(t, `{"type":"array","max_items":1,"items":{"type":"object","members":{}}}`, 64)
	accepts(t, empty, `[]`, `[]`)
	accepts(t, empty, `[{}]`, `[{}]`)
	accepts(t, empty, `[ { } ]`, `[{}]`)
	refuses(t, empty, `[{"a":1}]`, 403, ReasonKeys)
	refuses(t, empty, `[{},{}]`, 403, ReasonValue)
	big := shape(t, `{"type":"array","max_items":4096,"items":{"type":"integer","min":0,"max":0}}`, 8192)
	at := "[" + strings.Repeat("0,", 4095) + "0]"
	accepts(t, big, at, at)
	refuses(t, big, "["+strings.Repeat("0,", 4096)+"0]", 403, ReasonValue)
}

func TestShapeNullable(t *testing.T) {
	for _, src := range []string{
		`{"type":"string","max_bytes":4,"nullable":true}`, `{"type":"integer","min":0,"max":1,"nullable":true}`,
		`{"type":"boolean","nullable":true}`, `{"type":"array","max_items":1,"items":{"type":"boolean"},"nullable":true}`,
		`{"type":"object","members":{},"nullable":true}`,
	} {
		accepts(t, shape(t, src, 64), `null`, `null`)
		accepts(t, shape(t, src, 64), ` null `, `null`)
		refuses(t, shape(t, strings.Replace(src, `,"nullable":true`, ``, 1), 64), `null`, 400, ReasonType)
	}
	refuses(t, shape(t, `{"type":"boolean","nullable":false}`, 64), `null`, 400, ReasonType)
}

func TestShapeStrictJSON(t *testing.T) {
	s := shape(t, listenShape, 8192)
	for body, reason := range map[string]string{
		"\xef\xbb\xbf" + minimalListen:                "body_bom",
		`{"kind":"single","kind":"now","entries":[]}`: "body_duplicate_key",
		`{"kind":"\ud800","entries":[]}`:              "body_surrogate",
		"{\"kind\":\"\xff\",\"entries\":[]}":          "body_utf8",
		minimalListen + minimalListen:                 "body_trailing_data",
		`{"kind":"single","entries":[` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + `]}`: "body_depth",
		`{"kind":NaN}`: "body_non_finite",
		``:             "body_syntax",
	} {
		refuses(t, s, body, 400, reason)
	}
}

func TestShapeMemberOrder(t *testing.T) {
	s := shape(t, `{"type":"object","members":{"b":{"required":true,"shape":{"type":"boolean"}},"a":{"required":true,"shape":{"type":"boolean"}},`+
		`"B":{"required":false,"shape":{"type":"boolean"}},"é":{"required":false,"shape":{"type":"boolean"}},"a b":{"required":false,"shape":{"type":"boolean"}}}}`, 64)
	accepts(t, s, `{"é":true,"b":false,"a b":true,"a":true,"B":false}`, `{"B":false,"a":true,"a b":true,"b":false,"é":true}`)
}

// a nested failure reports the first fault in name order, so a body's reason does not depend on its spelling
func TestShapeReasonOrder(t *testing.T) {
	s := shape(t, `{"type":"object","members":{"a":{"required":true,"shape":{"type":"integer","min":0,"max":1}},"b":{"required":true,"shape":{"type":"boolean"}}}}`, 64)
	refuses(t, s, `{"b":1,"a":5}`, 403, ReasonValue)
	refuses(t, s, `{"a":5,"b":1}`, 403, ReasonValue)
	refuses(t, s, `{"b":true,"a":"x"}`, 400, ReasonType)
	refuses(t, s, `{"z":1,"a":"x","b":true}`, 403, ReasonKeys)
}

func TestShapeSchemaErrors(t *testing.T) {
	for src, want := range map[string]string{
		`[]`:                                  "want an object",
		`{}`:                                  `missing "type"`,
		`{"type":1}`:                          "type: want one of",
		`{"type":"number"}`:                   "type: want one of",
		`{"type":"boolean","extra":1}`:        `unknown key "extra"`,
		`{"type":"boolean","nullable":"yes"}`: "nullable: want true or false",
		`{"type":"object"}`:                   `missing "members"`,
		`{"type":"object","members":[]}`:      "members: want an object",
		`{"type":"object","members":{"a":{"shape":{"type":"boolean"}}}}`:                                            `missing "required"`,
		`{"type":"object","members":{"a":{"required":true}}}`:                                                       `missing "shape"`,
		`{"type":"object","members":{"a":{"required":1,"shape":{"type":"boolean"}}}}`:                               "required: want true or false",
		`{"type":"object","members":{"a":{"required":true,"shape":{"type":"boolean"},"x":1}}}`:                      `unknown key "x"`,
		`{"type":"object","members":{"":{"required":true,"shape":{"type":"boolean"}}}}`:                             "name: want 1 to 128 bytes",
		`{"type":"object","members":{"a":{"required":true,"shape":{"type":"boolean"}}},"items":{"type":"boolean"}}`: `unknown key "items"`,
		`{"type":"array","max_items":1}`:                                                                            `missing "items"`,
		`{"type":"array","items":{"type":"boolean"}}`:                                                               `missing "max_items"`,
		`{"type":"array","items":{"type":"boolean"},"max_items":0}`:                                                 "max_items: want 1 to 4096",
		`{"type":"array","items":{"type":"boolean"},"max_items":4097}`:                                              "max_items: want 1 to 4096",
		`{"type":"array","items":{"type":"boolean"},"max_items":1.5}`:                                               "max_items: want an integer",
		`{"type":"array","items":{"type":"boolean"},"max_items":"2"}`:                                               "max_items: want an integer",
		`{"type":"array","items":{"type":"boolean"},"max_items":2,"min_items":3}`:                                   "min_items: want 0 to 2",
		`{"type":"array","items":{"type":"boolean"},"max_items":2,"min_items":-1}`:                                  "min_items: want an integer",
		`{"type":"array","items":{"type":"boolean"},"max_items":2,"max_bytes":3}`:                                   `unknown key "max_bytes"`,
		`{"type":"string"}`:                                          `missing "max_bytes"`,
		`{"type":"string","max_bytes":0}`:                            "max_bytes: want 1 to 8192",
		`{"type":"string","max_bytes":8193}`:                         "max_bytes: want 1 to 8192",
		`{"type":"string","max_bytes":4,"min_bytes":5}`:              "min_bytes: want 0 to 4",
		`{"type":"string","max_bytes":4,"enum":[]}`:                  "enum: want 1 to 64 strings",
		`{"type":"string","max_bytes":4,"enum":"a"}`:                 "enum: want 1 to 64 strings",
		`{"type":"string","max_bytes":4,"enum":[1]}`:                 "enum[0]: want a string",
		`{"type":"string","max_bytes":4,"enum":["a","a"]}`:           "enum[1]: listed twice",
		`{"type":"string","max_bytes":4,"enum":["abcde"]}`:           "enum[0]: outside min_bytes and max_bytes",
		`{"type":"string","max_bytes":4,"min_bytes":2,"enum":["a"]}`: "enum[0]: outside min_bytes and max_bytes",
		`{"type":"string","max_bytes":4,"re":"[a-z]+","enum":["A"]}`: "enum[0]: does not match re",
		`{"type":"string","max_bytes":4,"re":"("}`:                   "re: ",
		`{"type":"string","max_bytes":4,"re":1}`:                     "re: want a string",
		`{"type":"string","max_bytes":4,"min":1}`:                    `unknown key "min"`,
		`{"type":"integer","max":1}`:                                 `missing "min"`,
		`{"type":"integer","min":1}`:                                 `missing "max"`,
		`{"type":"integer","min":2,"max":1}`:                         "min: over max",
		`{"type":"integer","min":-0,"max":1}`:                        "min: want an integer",
		`{"type":"integer","min":1.0,"max":1}`:                       "min: want an integer",
		`{"type":"integer","min":1e2,"max":200}`:                     "min: want an integer",
		`{"type":"integer","min":0,"max":9223372036854775808}`:       "max: want an integer",
		`{"type":"integer","min":-9223372036854775809,"max":0}`:      "min: want an integer",
		`{"type":"integer","min":"0","max":1}`:                       "min: want an integer",
	} {
		if got := shapeErr(t, src, 8192); !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", src, got, want)
		}
	}
}

func TestShapeSchemaBounds(t *testing.T) {
	nest := func(n int) string {
		return strings.Repeat(`{"type":"array","max_items":1,"items":`, n-1) + `{"type":"boolean"}` + strings.Repeat(`}`, n-1)
	}
	shape(t, nest(MaxShapeDepth), 8192)
	if got := shapeErr(t, nest(MaxShapeDepth+1), 8192); !strings.Contains(got, fmt.Sprintf("more than %d shapes deep", MaxShapeDepth)) {
		t.Errorf("%q", got)
	}
	members := func(n int) string {
		var b strings.Builder
		b.WriteString(`{"type":"object","members":{`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `"m%d":{"required":false,"shape":{"type":"boolean"}}`, i)
		}
		b.WriteString(`}}`)
		return b.String()
	}
	shape(t, members(MaxShapeMembers), 8192)
	if got := shapeErr(t, members(MaxShapeMembers+1), 8192); !strings.Contains(got, fmt.Sprintf("at most %d members", MaxShapeMembers)) {
		t.Errorf("%q", got)
	}
	// a root object over four objects of n booleans: 1+4*(1+n) shapes, 253 for 62 and 257 for 63
	wide := func(n int) string {
		obj := members(n)
		return `{"type":"object","members":{"a":{"required":false,"shape":` + obj + `},"b":{"required":false,"shape":` + obj +
			`},"c":{"required":false,"shape":` + obj + `},"d":{"required":false,"shape":` + obj + `}}}`
	}
	shape(t, wide(62), 8192)
	if got := shapeErr(t, wide(63), 8192); !strings.Contains(got, fmt.Sprintf("more than %d shapes", MaxShapeNodes)) {
		t.Errorf("%q", got)
	}
	enum := func(n int) string {
		l := make([]string, n)
		for i := range l {
			l[i] = fmt.Sprintf(`"e%d"`, i)
		}
		return `{"type":"string","max_bytes":4,"enum":[` + strings.Join(l, ",") + `]}`
	}
	shape(t, enum(MaxEnum), 8192)
	if got := shapeErr(t, enum(MaxEnum+1), 8192); !strings.Contains(got, "want 1 to 64 strings") {
		t.Errorf("%q", got)
	}
	name := func(n int) string {
		return `{"type":"object","members":{"` + strings.Repeat("n", n) + `":{"required":false,"shape":{"type":"boolean"}}}}`
	}
	shape(t, name(MaxNameBytes), 8192)
	if got := shapeErr(t, name(MaxNameBytes+1), 8192); !strings.Contains(got, "want 1 to 128 bytes") {
		t.Errorf("%q", got)
	}
	// {"k":"aaaa"} is 12 bytes: the shortest body by its declared bounds fits exactly 12, not 11
	short := `{"type":"object","members":{"k":{"required":true,"shape":{"type":"string","min_bytes":4,"max_bytes":8}}}}`
	shape(t, short, 12)
	if got := shapeErr(t, short, 11); !strings.Contains(got, "shortest body is 12 bytes, over the limit of 11") {
		t.Errorf("%q", got)
	}
	// the shortest body counts required members only, the smallest integer text and null where a shape allows it
	for src, n := range map[string]int{
		`{"type":"object","members":{"a":{"required":false,"shape":{"type":"string","min_bytes":99,"max_bytes":99}}}}`: 2,
		`{"type":"integer","min":-50,"max":-12}`:                                  3,
		`{"type":"integer","min":12345,"max":99999}`:                              5,
		`{"type":"integer","min":-9,"max":9}`:                                     1,
		`{"type":"string","max_bytes":8,"enum":["abcdef","ab"]}`:                  4,
		`{"type":"string","min_bytes":6,"max_bytes":8,"nullable":true}`:           4,
		`{"type":"array","min_items":3,"max_items":3,"items":{"type":"boolean"}}`: 16,
		`{"type":"boolean"}`: 4,
		`{"type":"object","members":{"x":{"required":true,"shape":{"type":"boolean"}},"y":{"required":true,"shape":{"type":"boolean"}}}}`: 19,
	} {
		shape(t, src, n)
		if got := shapeErr(t, src, n-1); !strings.Contains(got, fmt.Sprintf("shortest body is %d bytes", n)) {
			t.Errorf("%s: %q", src, got)
		}
	}
}
