package matcher

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	countsDoc = "query {\n  counts {\n    widgets\n    gadgets\n  }\n}"
	pingDoc   = "{ ping }"
)

var (
	countsBody = `{"query":"query {\n  counts {\n    widgets\n    gadgets\n  }\n}"}`
	pingBody   = `{"query":"{ ping }"}`
)

func docs(t testing.TB, max int, list ...string) *Documents {
	t.Helper()
	d, err := NewDocuments(list, max)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func standard(t testing.TB) *Documents { return docs(t, 8192, countsDoc, pingDoc) }

func TestMatchClientSpellings(t *testing.T) {
	d := standard(t)
	for _, body := range []string{
		countsBody,
		" {\n\t\"query\" :\r\n " + `"query {\n  counts {\n    widgets\n    gadgets\n  }\n}"` + " }\n",
		`{"query":"\u0071uery {\u000a  counts {\n    widgets\n    gadgets\n  \u007d\n}"}`,
		`{"query":"query {\u000A  counts {\n    widgets\n    gadgets\n  }\n\u007D"}`,
	} {
		got, f := d.Match([]byte(body))
		if f != nil || string(got) != countsBody {
			t.Errorf("%s: %s %+v", body, got, f)
		}
	}
	got, f := docs(t, 8192, "a/b").Match([]byte(`{"query":"a\/b"}`))
	if f != nil || string(got) != `{"query":"a/b"}` {
		t.Errorf("%s %+v", got, f)
	}
	if d.ContentType() != "application/json" {
		t.Errorf("%q", d.ContentType())
	}
}

func TestMatchOtherDocuments(t *testing.T) {
	d := standard(t)
	q := func(doc string) string {
		b, _ := json.Marshal(map[string]string{"query": doc})
		return string(b)
	}
	for _, doc := range []string{
		countsDoc + "\n", "\n" + countsDoc, strings.ReplaceAll(countsDoc, "\n", "\r\n"), strings.ReplaceAll(countsDoc, "  ", "\t"),
		strings.ReplaceAll(countsDoc, "  ", "   "), "query{\n  counts {\n    widgets\n    gadgets\n  }\n}",
		"# counts\n" + countsDoc, countsDoc + " # trailing", strings.Replace(countsDoc, "widgets\n", "widgets # c\n", 1),
		"{ping}", "{ ping } ", "{ ping, }", "{\xc2\xa0ping }", "{ ping\xe2\x80\x8b }",
		countsDoc + "\nquery other {\n  secrets\n}", "query counts {\n  counts {\n    widgets\n    gadgets\n  }\n}",
		"query {\n  counts {\n    widgets\n    gadgets\n  }\n}\nmutation {\n  wipe\n}",
		// a sensitive field aliased into the allowed shape, added beside it, or with an argument
		"query {\n  counts: secrets {\n    widgets\n    gadgets\n  }\n}", "query {\n  counts {\n    widgets: secret\n    gadgets\n  }\n}",
		"query {\n  counts {\n    widgets\n    gadgets\n  }\n  secrets\n}", "query {\n  counts(all: true) {\n    widgets\n    gadgets\n  }\n}",
		"{ ping: secrets }", "{ ping @include(if: true) }", "subscription { ping }", "mutation { ping }",
		strings.ToUpper(countsDoc), strings.Replace(countsDoc, "query", "Query", 1), countsDoc[:len(countsDoc)-1], "{ ping", "",
		"{ ping }\x00", "\x00{ ping }",
	} {
		got, f := d.Match([]byte(q(doc)))
		if got != nil || f == nil || f.Status != 403 || f.Reason != ReasonDocument {
			t.Errorf("%q: %s %+v", doc, got, f)
		}
	}
}

func TestMatchOtherShapes(t *testing.T) {
	d := standard(t)
	for _, c := range []struct {
		body   string
		status int
		reason string
	}{
		{`[` + pingBody + `]`, 400, ReasonType}, {`[` + pingBody + `,` + countsBody + `]`, 400, ReasonType}, {`[]`, 400, ReasonType},
		{`"{ ping }"`, 400, ReasonType}, {`null`, 400, ReasonType}, {`1`, 400, ReasonType}, {`true`, 400, ReasonType},
		{`{"query":null}`, 400, ReasonType}, {`{"query":1}`, 400, ReasonType}, {`{"query":["{ ping }"]}`, 400, ReasonType},
		{`{"query":{"query":"{ ping }"}}`, 400, ReasonType}, {`{"query":true}`, 400, ReasonType},
		{`{"query":1e400}`, 400, ReasonType}, {`{"query":-0}`, 400, ReasonType}, {" \r\n\t[" + pingBody + "]", 400, ReasonType},
		{`{"query":"{ ping }","variables":{}}`, 403, ReasonKeys}, {`{"query":"{ ping }","variables":null}`, 403, ReasonKeys},
		{`{"query":"{ ping }","operationName":null}`, 403, ReasonKeys},
		{`{"query":"{ ping }\nquery other { secrets }","operationName":"other"}`, 403, ReasonKeys},
		{`{"query":"{ ping }","extensions":{"persistedQuery":{"version":1,"sha256Hash":"` + strings.Repeat("ab", 32) + `"}}}`, 403, ReasonKeys},
		{`{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"` + strings.Repeat("ab", 32) + `"}}}`, 403, ReasonKeys},
		{`{"variables":{},"query":"{ ping }"}`, 403, ReasonKeys}, {`{}`, 403, ReasonKeys}, {`{"Query":"{ ping }"}`, 403, ReasonKeys},
		{`{"QUERY":"{ ping }"}`, 403, ReasonKeys}, {`{"query ":"{ ping }"}`, 403, ReasonKeys}, {`{"\u0000query":"{ ping }"}`, 403, ReasonKeys},
		{`{"qu\u0065ry\u0000":"{ ping }"}`, 403, ReasonKeys}, {`{"documentId":"{ ping }"}`, 403, ReasonKeys},
		{`{"query":1,"x":2}`, 403, ReasonKeys},
		// duplicate keys, written alike or through an escape: a parser differential is refused before the keys count
		{`{"query":"{ ping }","query":"{ secrets }"}`, 400, "body_duplicate_key"},
		{`{"query":"{ secrets }","query":"{ ping }"}`, 400, "body_duplicate_key"},
		{`{"query":"{ ping }","\u0071uery":"{ secrets }"}`, 400, "body_duplicate_key"},
		{`{"query":"{ ping }","x":{"a":1,"a":2}}`, 400, "body_duplicate_key"},
		{"\xef\xbb\xbf" + pingBody, 400, "body_bom"}, {pingBody + pingBody, 400, "body_trailing_data"},
		{`{"query":NaN}`, 400, "body_non_finite"},
		{"{\"query\":\"{ ping \xff}\"}", 400, "body_utf8"}, {`{"query":"{ ping \ud800}"}`, 400, "body_surrogate"},
		{`{"query":"{ ping }"`, 400, "body_syntax"}, {"", 400, "body_syntax"}, {" ", 400, "body_syntax"},
		{`query={ ping }`, 400, "body_syntax"}, {"{ ping }", 400, "body_syntax"},
		{`{"query":"{ ping }","x":` + strings.Repeat("[", 32) + strings.Repeat("]", 32) + `}`, 400, "body_depth"},
		{`{"query":"{ ping }","x":` + strings.Repeat("[", 31) + strings.Repeat("]", 31) + `}`, 403, ReasonKeys},
	} {
		got, f := d.Match([]byte(c.body))
		if got != nil || f == nil || f.Status != c.status || f.Reason != c.reason {
			t.Errorf("%q: %s %+v, want %d %s", c.body, got, f, c.status, c.reason)
		}
	}
}

func TestMediaType(t *testing.T) {
	matchers := []Matcher{standard(t), shape(t, listenShape, 8192)}
	for _, v := range []string{"application/json", "Application/JSON", "APPLICATION/JSON", "application/json; charset=utf-8",
		"application/json;charset=utf-8", "application/json; charset=UTF-8", "application/json ; charset=Utf-8",
		"application/json;  charset=utf-8", "application/json\t;\tcharset=utf-8", "application/json \t; \tcharset=utf-8",
		"application/json; CHARSET=utf-8"} {
		for _, m := range matchers {
			if f := m.Media([]string{v}); f != nil {
				t.Errorf("%T %q: %+v", m, v, f)
			}
		}
	}
	for _, vs := range [][]string{nil, {}, {""}, {"application/json", "application/json"}, {"application/json "},
		{"application/json\t"}, {" application/json"}, {"application/json;"}, {"application/json; "}, {"application/json; charset=utf-8 "},
		{"application/json; charset=utf-8;"}, {"application/json; charset=utf8"}, {"application/json; charset=utf-16"},
		{"application/json; charset=iso-8859-1"}, {`application/json; charset="utf-8"`}, {"application/json; charset = utf-8"},
		{"application/json; charset =utf-8"}, {"application/json; charset= utf-8"}, {"application/json; charset=utf-8; x=y"},
		{"application/json; x=y"}, {"application/json; boundary=x"}, {"application/json, text/plain"}, {"application/json,"},
		{"application/graphql"}, {"application/graphql+json"}, {"application/graphql-response+json"}, {"application/jsonx"},
		{"application/json+x"}, {"application/json-patch+json"}, {"application/x-www-form-urlencoded"},
		{"multipart/form-data; boundary=----x"}, {"multipart/mixed"}, {"text/json"}, {"text/plain"}, {"application/*"}, {"*/*"},
		{"application"}, {"application/"}, {"json"}, {"application/json\x00"}, {"application/json;charset=utf-8,application/json"},
		{"application/ json"}, {"application /json"}, {"application\\json"},
		// the long s, which unicode case folding takes for an s
		{"application/j\xc5\xbfon"}, {"application/json; char\xc5\xbfet=utf-8"}} {
		for _, m := range matchers {
			if f := m.Media(vs); f == nil || f.Status != 400 || f.Reason != ReasonContentType {
				t.Errorf("%T %q: %+v", m, vs, f)
			}
		}
	}
}

func TestNewDocuments(t *testing.T) {
	many := make([]string, MaxDocuments+1)
	for i := range many {
		many[i] = fmt.Sprintf("{ ping%d }", i)
	}
	for _, c := range []struct {
		docs []string
		max  int
	}{
		{nil, 8192}, {[]string{}, 8192}, {[]string{""}, 8192}, {[]string{pingDoc, ""}, 8192}, {[]string{pingDoc, pingDoc}, 8192},
		{many, 8192},
		// the shortest body a client can send for the document must fit the route's limit
		{[]string{pingDoc}, len(pingBody) - 1}, {[]string{countsDoc}, len(countsBody) - 1},
	} {
		if _, err := NewDocuments(c.docs, c.max); err == nil {
			t.Errorf("%d docs, max %d: accepted", len(c.docs), c.max)
		}
	}
	for _, c := range []struct {
		docs []string
		max  int
	}{
		{many[:MaxDocuments], 8192}, {[]string{pingDoc}, len(pingBody)}, {[]string{countsDoc}, len(countsBody)},
		{[]string{"{ ping }", "{ ping } "}, 8192},
	} {
		if _, err := NewDocuments(c.docs, c.max); err != nil {
			t.Errorf("%d docs, max %d: %v", len(c.docs), c.max, err)
		}
	}
}

// the forwarded body escapes what json requires and nothing else, as a JSON.stringify of {query} does: the quote,
// the backslash and the control characters (the short forms where json has one, else \u00xx in lower case)
func TestForwardEscapes(t *testing.T) {
	for doc, want := range map[string]string{
		"a\"b\\c/d":        `{"query":"a\"b\\c/d"}`,
		"\b\f\n\r\t":       `{"query":"\b\f\n\r\t"}`,
		"\x00\x01\x0b\x1f": `{"query":"\u0000\u0001\u000b\u001f"}`,
		"\x7f <>&'\xc3\xa9\xe2\x80\xa8\xe2\x80\xa9\xf0\x9f\x98\x80": "{\"query\":\"\x7f <>&'\xc3\xa9\xe2\x80\xa8\xe2\x80\xa9\xf0\x9f\x98\x80\"}",
		"\xef\xbf\xbd": "{\"query\":\"\xef\xbf\xbd\"}",
	} {
		got, f := docs(t, 8192, doc).Match([]byte(want))
		if f != nil || string(got) != want {
			t.Errorf("%q: %s %+v", doc, got, f)
		}
	}
}

// the matcher hands back the body it built at load: changing the request afterwards leaves what is forwarded
// as it was
func TestMatchReturnsBuiltBody(t *testing.T) {
	d := standard(t)
	in := []byte(pingBody)
	got, _ := d.Match(in)
	copy(in, bytes.Repeat([]byte("x"), len(in)))
	if string(got) != pingBody {
		t.Errorf("%s", got)
	}
	again, _ := d.Match([]byte(pingBody))
	if string(again) != pingBody {
		t.Errorf("%s", again)
	}
}

var fuzzDocs = []string{countsDoc, pingDoc, "a\"b\\c\x01\xe2\x80\xa8", "query {\n  other: counts {\n    widgets\n  }\n}"}

func FuzzMatch(f *testing.F) {
	for _, s := range []string{countsBody, pingBody, `{"\u0071uery":"{ ping }"}`, `[` + pingBody + `]`,
		`{"query":"{ ping }","variables":{}}`, `{"query":"{ ping }","query":"{ secrets }"}`, `{"query":"a\"b\\c\u0001\u2028"}`,
		"\xef\xbb\xbf" + pingBody, `{"query":NaN}`} {
		f.Add([]byte(s))
	}
	d := docs(f, 8192, fuzzDocs...)
	canonical := map[string]string{}
	for _, doc := range fuzzDocs {
		got, fl := d.Match(forwardBody(doc))
		if fl != nil {
			f.Fatalf("%q: %+v", doc, fl)
		}
		canonical[string(got)] = doc
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, fl := d.Match(data)
		if fl != nil {
			if got != nil || fl.Status != 400 && fl.Status != 403 || !strings.HasPrefix(fl.Reason, "body_") {
				t.Fatalf("%q: %q %+v", data, got, fl)
			}
			return
		}
		// only a body built from a configured document is ever forwarded
		doc, ok := canonical[string(got)]
		if !ok {
			t.Fatalf("%q forwarded %q", data, got)
		}
		// and only for a request that encoding/json reads as exactly that document under the one key query
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil || len(m) != 1 || m["query"] != doc || !utf8.Valid(data) {
			t.Fatalf("%q forwarded for %v (%v)", data, m, err)
		}
	})
}

func FuzzDocuments(f *testing.F) {
	for _, s := range fuzzDocs {
		f.Add(s, 8192)
	}
	f.Add("\x00\x7f\xff", 8192)
	f.Add("x", 14)
	f.Fuzz(func(t *testing.T, doc string, max int) {
		d, err := NewDocuments([]string{doc}, max)
		if err != nil {
			return
		}
		body := forwardBody(doc)
		var back struct{ Query *string }
		if !utf8.ValidString(doc) || len(body) > max || json.Unmarshal(body, &back) != nil || back.Query == nil || *back.Query != doc {
			t.Fatalf("%q: %q", doc, body)
		}
		if got, fl := d.Match(body); fl != nil || !bytes.Equal(got, body) {
			t.Fatalf("%q: the canonical body is refused: %+v", doc, fl)
		}
	})
}

// documents compare byte for byte after JSON unescaping and nothing else: no Unicode normalization, so a
// composed and a decomposed spelling are two documents, each matched only by itself however it is escaped
func TestMatchUnicodeForms(t *testing.T) {
	const composed, decomposed = "{ caf\xc3\xa9 }", "{ cafe\xcc\x81 }"
	for _, c := range []struct {
		doc   string
		match []string
		other []string
	}{
		{composed, []string{"{\"query\":\"{ caf\xc3\xa9 }\"}", `{"query":"{ caf\u00e9 }"}`, `{"query":"{ caf\u00E9 }"}`},
			[]string{"{\"query\":\"{ cafe\xcc\x81 }\"}", `{"query":"{ cafe\u0301 }"}`, `{"query":"{ cafe }"}`,
				`{"query":"{ caf\u0065 }"}`, "{\"query\":\"{ CAF\xc3\x89 }\"}", "{\"query\":\"{ caf\xef\xbd\x85 }\"}"}},
		{decomposed, []string{"{\"query\":\"{ cafe\xcc\x81 }\"}", `{"query":"{ cafe\u0301 }"}`, `{"query":"{ caf\u0065\u0301 }"}`},
			[]string{"{\"query\":\"{ caf\xc3\xa9 }\"}", `{"query":"{ caf\u00e9 }"}`, `{"query":"{ cafe }"}`}},
	} {
		d := docs(t, 8192, c.doc)
		for _, body := range c.match {
			if got, f := d.Match([]byte(body)); f != nil || string(got) != `{"query":"`+c.doc+`"}` {
				t.Errorf("%q: %q %+v", body, got, f)
			}
		}
		for _, body := range c.other {
			if got, f := d.Match([]byte(body)); got != nil || f == nil || f.Reason != ReasonDocument {
				t.Errorf("%q: %q %+v", body, got, f)
			}
		}
	}
}

// a character outside the basic plane matches as raw UTF-8 or as its surrogate pair, in either hex case, and is
// forwarded as raw UTF-8; a pair out of order, a lone half or CESU-8 bytes never match
func TestMatchSurrogatePairs(t *testing.T) {
	const doc = "{ ping(tag: \"\xf0\x9f\x98\x80\") }"
	want := "{\"query\":\"{ ping(tag: \\\"\xf0\x9f\x98\x80\\\") }\"}"
	d := docs(t, 8192, doc)
	for _, body := range []string{want, `{"query":"{ ping(tag: \"\ud83d\ude00\") }"}`, `{"query":"{ ping(tag: \"\uD83D\uDE00\") }"}`,
		`{"query":"{ ping(tag: \u0022\ud83d\uDE00\u0022) }"}`} {
		if got, f := d.Match([]byte(body)); f != nil || string(got) != want {
			t.Errorf("%q: %q %+v", body, got, f)
		}
	}
	for body, reason := range map[string]string{
		`{"query":"{ ping(tag: \"\ude00\ud83d\") }"}`:                     "body_surrogate",
		`{"query":"{ ping(tag: \"\ud83d\") }"}`:                           "body_surrogate",
		"{\"query\":\"{ ping(tag: \\\"\xed\xa0\xbd\xed\xb8\x80\\\") }\"}": "body_utf8",
		`{"query":"{ ping(tag: \"\ud83d\ude01\") }"}`:                     ReasonDocument,
		`{"query":"{ ping(tag: \"\u1f600\") }"}`:                          ReasonDocument,
	} {
		if got, f := d.Match([]byte(body)); got != nil || f == nil || f.Reason != reason {
			t.Errorf("%q: %q %+v, want %s", body, got, f, reason)
		}
	}
}

func TestMatchEscapedKey(t *testing.T) {
	d := standard(t)
	for _, key := range []string{`query`, `\u0071uery`, `quer\u0079`, `\u0071\u0075\u0065\u0072\u0079`, `q\u0075ery`} {
		if got, f := d.Match([]byte(`{"` + key + `":"{ ping }"}`)); f != nil || string(got) != pingBody {
			t.Errorf("%s: %q %+v", key, got, f)
		}
	}
	for _, key := range []string{`\u0051uery`, `qu\u0045ry`, `qu\/ery`, `\ufeffquery`, `query\u200b`, `q\\uery`,
		`\"query`, `query\"`, `quer\u0079 `, "qu\xc3\xa9ry"} {
		got, f := d.Match([]byte(`{"` + key + `":"{ ping }"}`))
		if got != nil || f == nil || *f != (Failure{403, "body_keys"}) {
			t.Errorf("%s: %q %+v", key, got, f)
		}
	}
}
