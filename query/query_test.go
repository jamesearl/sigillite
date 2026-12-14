package query

import (
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

const iso = `[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z`

func param(name, pattern string, required bool) Param {
	return Param{Name: name, Pattern: regexp.MustCompile(`^(?:` + pattern + `)$`), Required: required}
}

// the test spec most cases run against: two required dates, a flag, a page pinned to 1, a size range, a free
// label and a pattern that reads `+` literally
func example(t testing.TB, fold bool) *Spec {
	t.Helper()
	s, err := NewSpec([]Param{param("start", iso, true), param("end", iso, true), param("flag", "true|false", false),
		param("page", "1", false), param("size", "[1-9]|[1-4][0-9]|50", false), param("label", "(?s).{0,600}", false),
		param("plus", `a\+b`, false), param("spaced", "a b", false)}, fold)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const (
	start      = "start=2030-11-01T00:00:00.000Z"
	end        = "end=2030-11-30T23:59:59.999Z"
	dates      = start + "&" + end
	canonDates = "end=2030-11-30T23%3A59%3A59.999Z&start=2030-11-01T00%3A00%3A00.000Z"
)

func canon(parts ...string) string {
	all := append([]string{"end=2030-11-30T23%3A59%3A59.999Z", "start=2030-11-01T00%3A00%3A00.000Z"}, parts...)
	sort.Slice(all, func(i, j int) bool { return strings.SplitN(all[i], "=", 2)[0] < strings.SplitN(all[j], "=", 2)[0] })
	return strings.Join(all, "&")
}

type checkCase struct {
	raw       string
	has       bool
	status    int
	reason    string
	canonical string
}

func runChecks(t *testing.T, s *Spec, cases []checkCase) {
	t.Helper()
	for _, c := range cases {
		got, f := s.Check(c.raw, c.has)
		switch {
		case c.status == 0 && f != nil:
			t.Errorf("%q: refused %+v", c.raw, f)
		case c.status == 0 && got != c.canonical:
			t.Errorf("%q: canonical %q, want %q", c.raw, got, c.canonical)
		case c.status != 0 && (f == nil || f.Status != c.status || f.Reason != c.reason):
			t.Errorf("%q: %+v %q, want %d %s", c.raw, f, got, c.status, c.reason)
		case c.status != 0 && got != "":
			t.Errorf("%q: a refusal with a query %q", c.raw, got)
		}
	}
}

func TestDecode(t *testing.T) {
	for raw, want := range map[string]string{
		"": "", "a": "a", "+": " ", "%20": " ", "%2B": "+", "%2b": "+", "%3A": ":", "%3a": ":", "a+b%20c": "a b c",
		"%25": "%", "%2525": "%25", "%41%42": "AB", "%7E": "~", "%7e": "~", "%5f": "_", "~": "~", "%C3%A9": "\u00e9", "%c3%a9": "\u00e9",
		"%E2%82%AC": "\u20ac", "%F0%9F%98%80": "\U0001F600", "%F4%8F%BF%BF": "\U0010FFFF", "%C2%A0": "\u00a0",
		"%E2%80%A8": "\u2028", "%EF%BB%BF": "\ufeff", "2030-11-01T00:00:00.000Z": "2030-11-01T00:00:00.000Z",
		"%3D%26%3F%23": "=&?#", "a;b": "a;b", "%3B": ";",
	} {
		if got, ok := Decode(raw); !ok || got != want {
			t.Errorf("%q: %q %v, want %q", raw, got, ok, want)
		}
	}
}

func TestDecodeRefusals(t *testing.T) {
	for _, raw := range []string{
		// malformed escapes
		"%", "%4", "%G1", "%1G", "%3G", "%4:", "%4@", "%4`", "%4g", "%%", "a%", "%%41", "%4%31", "%u0041", "% 41", "%+1", "%-1", "%0x",
		// a bad escape whose bytes, read as hex anyway, would start a valid sequence
		"%G0%9F%98%80", "%g4%8F%BF%BF", "%Z3%A9",
		// C0, DEL and C1 control characters, escaped and raw
		"%00", "%01", "%09", "%0A", "%0D", "%1F", "%7F", "%C2%80", "%C2%85", "%C2%9F", "a\x00", "\x01", "\x7f", "\t",
		// invalid utf-8 as overlong forms, surrogates, lone or truncated sequences, past U+10FFFF and never-valid bytes
		"%C0%AF", "%C0%80", "%C1%BF", "%E0%80%AF", "%E0%9F%BF", "%F0%80%80%AF", "%F0%8F%BF%BF", "%ED%A0%80",
		"%ED%BF%BF", "%80", "%BF", "%C3", "%E2%82", "%F0%9F%98", "%F4%90%80%80", "%F5%80%80%80", "%FF", "%FE",
		"\xff", "\xc3", "a%C3%28",
	} {
		if got, ok := Decode(raw); ok {
			t.Errorf("%q decoded to %q", raw, got)
		}
	}
}

func TestEncode(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "AZaz09-._~": "AZaz09-._~", " ": "%20", "+": "%2B", ":": "%3A", "%": "%25", "*": "%2A", "!": "%21",
		"'": "%27", "(": "%28", ")": "%29", "&=?#;,/@$": "%26%3D%3F%23%3B%2C%2F%40%24", "\u00e9": "%C3%A9",
		"\U0001F600": "%F0%9F%98%80", "2030-11-01T00:00:00.000Z": "2030-11-01T00%3A00%3A00.000Z",
		"\"<>[\\]^`{|}": "%22%3C%3E%5B%5C%5D%5E%60%7B%7C%7D",
	} {
		if got := Encode(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// a date written with `%3A` (a form serializer) and with a raw `:` (a client that leaves it) is one value, and
// both leave as the same canonical bytes
func TestColonInDate(t *testing.T) {
	s := example(t, true)
	for _, raw := range []string{dates, "start=2030-11-01T00%3A00%3A00.000Z&end=2030-11-30T23%3A59%3A59.999Z",
		"start=2030-11-01T00%3a00%3a00.000Z&end=2030-11-30T23:59%3A59.999Z", end + "&" + start} {
		got, f := s.Check(raw, true)
		if f != nil || got != canonDates {
			t.Errorf("%q: %q %+v", raw, got, f)
		}
	}
}

// `+` is a space, `%2B` a plus: each meets only the pattern that reads it that way, and leaves as %20 or %2B, so
// no upstream's own `+` convention can read it otherwise
func TestPlus(t *testing.T) {
	runChecks(t, example(t, true), []checkCase{
		{raw: dates + "&spaced=a+b", has: true, canonical: canon("spaced=a%20b")},
		{raw: dates + "&spaced=a%2Bb", has: true, status: 403, reason: "query"},
		{raw: dates + "&plus=a%2Bb", has: true, canonical: canon("plus=a%2Bb")},
		{raw: dates + "&plus=a+b", has: true, status: 403, reason: "query"},
	})
}

func TestDuplicateNames(t *testing.T) {
	runChecks(t, example(t, true), []checkCase{
		{raw: dates + "&page=1&page=1", has: true, status: 400, reason: "query_dup"},
		{raw: dates + "&Start=2030-11-01T00:00:00.000Z", has: true, status: 400, reason: "query_dup"},
		// a name no route declares, twice, is a duplicate before it is undeclared
		{raw: dates + "&x=1&X=2", has: true, status: 400, reason: "query_dup"},
		// an escaped name is never decoded, so it is another name: undeclared, no duplicate
		{raw: dates + "&page=1&p%61ge=1", has: true, status: 403, reason: "query"},
	})
	// with case kept, Start is another name, so it is undeclared and no duplicate
	runChecks(t, example(t, false), []checkCase{
		{raw: dates + "&Start=2030-11-01T00:00:00.000Z", has: true, status: 403, reason: "query"},
		{raw: dates + "&page=1&page=1", has: true, status: 400, reason: "query_dup"},
	})
}

func TestMissingAndUndeclared(t *testing.T) {
	runChecks(t, example(t, true), []checkCase{
		{raw: start, has: true, status: 403, reason: "query"},
		{raw: "", has: false, status: 403, reason: "query"},
		{raw: dates + "&other=1", has: true, status: 403, reason: "query"},
		// an undeclared value is never decoded, so its bad escape is no 400
		{raw: dates + "&other=%G1", has: true, status: 403, reason: "query"},
		{raw: dates + "&start.=1", has: true, status: 403, reason: "query"},
	})
}

func TestSizeRange(t *testing.T) {
	var cases []checkCase
	for _, ok := range []string{"1", "50"} {
		cases = append(cases, checkCase{raw: dates + "&size=" + ok, has: true, canonical: canon("size=" + ok)})
	}
	for _, bad := range []string{"0", "51", "+5"} {
		cases = append(cases, checkCase{raw: dates + "&size=" + bad, has: true, status: 403, reason: "query"})
	}
	runChecks(t, example(t, true), cases)
}

func TestStructureFaults(t *testing.T) {
	runChecks(t, example(t, true), []checkCase{
		{raw: "", has: true, status: 400, reason: "query_syntax"},
		{raw: dates + "&", has: true, status: 400, reason: "query_syntax"},
		{raw: "&" + dates, has: true, status: 400, reason: "query_syntax"},
		{raw: start + "&&" + end, has: true, status: 400, reason: "query_syntax"},
		{raw: "&&", has: true, status: 400, reason: "query_syntax"},
		{raw: dates + "&=x", has: true, status: 400, reason: "query_syntax"},
		{raw: "=", has: true, status: 400, reason: "query_syntax"},
		{raw: dates + "&flag", has: true, status: 400, reason: "query_syntax"},
		{raw: dates + "&label", has: true, status: 400, reason: "query_syntax"},
	})
}

func TestEmptyValues(t *testing.T) {
	runChecks(t, example(t, true), []checkCase{
		{raw: dates + "&flag=", has: true, status: 403, reason: "query"},
		{raw: dates + "&label=", has: true, canonical: canon("label=")},
		{raw: "start=&" + end, has: true, status: 403, reason: "query"},
	})
}

func TestSemicolon(t *testing.T) {
	runChecks(t, example(t, true), []checkCase{
		{raw: dates + "&page=1;size=50", has: true, status: 403, reason: "query"},
		{raw: dates + "&label=x;size=99", has: true, canonical: canon("label=x%3Bsize%3D99")},
		{raw: dates + ";flag=true", has: true, status: 403, reason: "query"},
		{raw: dates + "&page;=1", has: true, status: 403, reason: "query"},
	})
}

func TestReservedBytesEscaped(t *testing.T) {
	runChecks(t, example(t, true), []checkCase{
		{raw: dates + "&label=a~b-c.d_e", has: true, canonical: canon("label=a~b-c.d_e")},
		{raw: dates + "&label=*!'()$,/:@?", has: true, canonical: canon("label=%2A%21%27%28%29%24%2C%2F%3A%40%3F")},
		{raw: dates + "&label=%c3%a9%e2%82%ac", has: true, canonical: canon("label=%C3%A9%E2%82%AC")},
		{raw: dates + "&label=a=b", has: true, canonical: canon("label=a%3Db")},
		// an escaped delimiter decodes into the value it is written in and leaves escaped: the rebuilt query holds one
		// part per declared parameter sent, so a value can never become a name of its own
		{raw: dates + "&label=%26page%3D2", has: true, canonical: canon("label=%26page%3D2")},
		{raw: dates + "&label=x%23frag", has: true, canonical: canon("label=x%23frag")},
		{raw: dates + "&label=%2F..%2F..%2FAuth%2FKeys", has: true, canonical: canon("label=%2F..%2F..%2FAuth%2FKeys")},
		{raw: dates + "&label=%2B%20+", has: true, canonical: canon("label=%2B%20%20")},
		{raw: dates + "&label=%2525", has: true, canonical: canon("label=%2525")},
	})
}

func TestRebuiltQueryCap(t *testing.T) {
	s, err := NewSpec([]Param{param("label", "(?s).{0,600}", true)}, true)
	if err != nil {
		t.Fatal(err)
	}
	// label= is 6 bytes; each raw `:` leaves as 3
	at := "label=" + strings.Repeat("a", 500) + "::"
	over := "label=" + strings.Repeat("a", 501) + "::"
	if got, f := s.Check(at, true); f != nil || len(got) != 512 {
		t.Errorf("512: %d %+v", len(got), f)
	}
	if got, f := s.Check(over, true); f == nil || f.Status != 400 || f.Reason != "query_size" || got != "" {
		t.Errorf("513: %d %+v", len(got), f)
	}
	if len(at) != 508 || len(over) != 509 {
		t.Fatalf("fixture %d %d", len(at), len(over))
	}
}

func TestNewSpecNameCollisions(t *testing.T) {
	if _, err := NewSpec([]Param{param("start", iso, true), param("Start", iso, true)}, true); err == nil {
		t.Error("start and Start under folded case")
	}
	if _, err := NewSpec([]Param{param("start", iso, true), param("start", iso, true)}, false); err == nil {
		t.Error("start twice under kept case")
	}
	s, err := NewSpec([]Param{param("start", iso, true), param("Start", "x", false)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, f := s.Check("start=2030-11-01T00:00:00.000Z&Start=x", true); f != nil || got != "Start=x&start=2030-11-01T00%3A00%3A00.000Z" {
		t.Errorf("%q %+v", got, f)
	}
	if _, err := NewSpec(nil, true); err == nil {
		t.Error("no parameters")
	}
}

func TestCanonicalOrder(t *testing.T) {
	s, err := NewSpec([]Param{param("b", "x", false), param("a", "x", false), param("C", "x", false), param("a.b", "x", false)}, false)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range s.Params() {
		names = append(names, p.Name)
	}
	if strings.Join(names, ",") != "C,a,a.b,b" {
		t.Errorf("%v", names)
	}
	if got, f := s.Check("b=x&a.b=x&a=x&C=x", true); f != nil || got != "C=x&a=x&a.b=x&b=x" {
		t.Errorf("%q %+v", got, f)
	}
}

func canonicalShape(t *testing.T, s *Spec, got string) {
	t.Helper()
	if got == "" {
		return
	}
	declared := map[string]bool{}
	for _, p := range s.Params() {
		declared[p.Name] = true
	}
	for _, part := range strings.Split(got, "&") {
		name, value, ok := strings.Cut(part, "=")
		if !ok || !declared[name] {
			t.Fatalf("part %q of %q", part, got)
		}
		if Encode(mustDecode(t, value)) != value {
			t.Fatalf("value %q is not canonical", value)
		}
	}
}

func mustDecode(t *testing.T, s string) string {
	t.Helper()
	v, ok := Decode(s)
	if !ok {
		t.Fatalf("%q does not decode", s)
	}
	return v
}

func cleanText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func FuzzDecode(f *testing.F) {
	for _, s := range []string{"", "a+b", "%3A", "%3a", "%G1", "%", "%00", "%C0%AF", "%C3%A9", "%F0%9F%98%80", "%ED%A0%80",
		"2030-11-01T00%3A00%3A00.000Z", "%2B+%20", "%C2%85", "\xff", "%%41"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		v, ok := Decode(raw)
		if !ok {
			return
		}
		if !cleanText(v) {
			t.Fatalf("%q decoded to %q", raw, v)
		}
		enc := Encode(v)
		again, ok := Decode(enc)
		if !ok || again != v {
			t.Fatalf("%q: %q -> %q -> %q %v", raw, v, enc, again, ok)
		}
		if Encode(again) != enc {
			t.Fatalf("encoding is not stable for %q", raw)
		}
	})
}

func FuzzEncode(f *testing.F) {
	for _, s := range []string{"", "a b", "+", "%", ":", "\u00e9", "\x00", "\x7f", "\u0085", "\xff", "~*!'()"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		enc := Encode(in)
		for i := 0; i < len(enc); i++ {
			c := enc[i]
			switch {
			case c == '%':
				if i+2 >= len(enc) || !strings.ContainsRune("0123456789ABCDEF", rune(enc[i+1])) ||
					!strings.ContainsRune("0123456789ABCDEF", rune(enc[i+2])) {
					t.Fatalf("%q: escape at %d", enc, i)
				}
				i += 2
			case !unreserved(c):
				t.Fatalf("%q: byte %q", enc, c)
			}
		}
		got, ok := Decode(enc)
		if want := cleanText(in); ok != want || ok && got != in {
			t.Fatalf("%q: %q %v", in, got, ok)
		}
	})
}

// whatever the raw query, an accepted one leaves as canonical bytes of declared names, at most MaxBytes, and the
// canonical query checks to itself
func FuzzCheck(f *testing.F) {
	for _, s := range []string{dates, dates + "&label=a+b%3A", dates + "&page=1&PAGE=1", "", "&", "=", dates + "&size=50",
		"start=2030-11-01T00%3A00%3A00.000Z&end=2030-11-30T23:59:59.999Z&label=%C3%A9", dates + "&label=" + strings.Repeat(":", 160)} {
		f.Add(s, true)
	}
	f.Add("", false)
	s := example(f, true)
	kept := example(f, false)
	f.Fuzz(func(t *testing.T, raw string, has bool) {
		for _, sp := range []*Spec{s, kept} {
			got, fl := sp.Check(raw, has)
			if fl != nil {
				if got != "" || fl.Status != 400 && fl.Status != 403 {
					t.Fatalf("%q: %q %+v", raw, got, fl)
				}
				continue
			}
			if len(got) > MaxBytes {
				t.Fatalf("%q: %d bytes", raw, len(got))
			}
			canonicalShape(t, sp, got)
			again, fl := sp.Check(got, got != "")
			if fl != nil || again != got {
				t.Fatalf("%q: canonical %q checks to %q %+v", raw, got, again, fl)
			}
		}
	})
}

// names fold by ASCII only: a letter whose Unicode fold is an ASCII one (the long s, the Kelvin sign) is another
// name, and so is one that differs only by `-` or `_`
func TestNameFoldASCII(t *testing.T) {
	s, err := NewSpec([]Param{param("size", "[0-9]", false), param("key", "[0-9]", false), param("a_b", "[0-9]", false)}, true)
	if err != nil {
		t.Fatal(err)
	}
	runChecks(t, s, []checkCase{
		{raw: "\u017fize=5", has: true, status: 403, reason: "query"},
		{raw: "\u212aey=5", has: true, status: 403, reason: "query"},
		{raw: "a-b=5", has: true, status: 403, reason: "query"},
		{raw: "SIZE=5&KEY=1&A_B=2", has: true, canonical: "a_b=2&key=1&size=5"},
		{raw: "size=5&\u017fize=5", has: true, status: 403, reason: "query"},
	})
}

// with no `?` the raw text is never read: a caller passes the empty string, and anything else changes nothing
func TestNoQueryMark(t *testing.T) {
	s, err := NewSpec([]Param{param("page", "1", false)}, true)
	if err != nil {
		t.Fatal(err)
	}
	runChecks(t, s, []checkCase{{raw: "", has: false, canonical: ""}, {raw: "page=2&&", has: false, canonical: ""},
		{raw: "page=1", has: true, canonical: "page=1"}})
}
