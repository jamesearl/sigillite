package httphead

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const host = "Host: gateway.test\r\n"

func line(target, method, version string) []byte {
	return []byte(method + " " + target + " " + version + "\r\n")
}

func parseTarget(t *testing.T, target string) (Target, bool) {
	t.Helper()
	return parseRequestLine(line(target, "GET", "HTTP/1.1"), false)
}

var syntaxTargets = []string{
	"//Sessions", "///Sessions", "/Sessions/", "/Sessions//x", "/./Sessions", "/System/../Sessions", "/Sessions/.",
	"/%53essions", "/Sessions%2F", "/%2e%2e/Auth/Keys", "/%2E%2E/Auth/Keys", "/Sessions%00", "/Sessions;x=1",
	"/Sessions\\..\\Auth", "/Sessions\xe9", "/Sessions\t", "http://upstream/Sessions", "", "/Sessions#x", "*", "/",
	"/Sessions:x", "/Sessions\x00", "/Sessions\x7f", "/Sessions\x0b", "/Sessions\x0c", "/Sessions\x1c",
	"/Sessions\x85", "/Sessions\xa0", "/Sessions?x#y", "/Sessions?%41ccessKey=x", "/Sessions?Access%4Bey=x",
	"/Sessions?x=\x01", "/Sessions?a b", "/Sessions?\xe9", "/Sessions?x=\"", "/Sessions?x=<", "/Sessions?x=\\",
	"/Sessions?x={", "/Sessions?x=[", "/Sessions?x=|", "/Sessions?x=^", "/Sessions?x=`", "/Ses sions",
	"upstream:8096", "/Sessions ", "Sessions", "/Sessions\r", "/Sessions\n", "/\xc3\xa9", "/Sessions+",
	"/Sessions~", "/Sessions!", "/Sessions*", "/Sessions@x", "/Sessions'",
}

var syntaxLines = []string{
	"GET /Sessions\r\n", "GET /Sessions HTTP/1.1\n", "get /Sessions HTTP/1.1\r\n", "GET /Sessions HTTP/1.2\r\n",
	"GET /Sessions HTTP/2.0\r\n", "GET /Sessions HTTP/0.9\r\n", "GET /Sessions http/1.1\r\n",
	"GET  /Sessions HTTP/1.1\r\n", "GET /Sessions  HTTP/1.1\r\n", "GET /Sessions HTTP/1.1 \r\n",
	" GET /Sessions HTTP/1.1\r\n", "GET /Sessions HTTP/1.1\r\r\n", "GET /Sessions HTTP/1.1", "\r\n", "",
	"GET\t/Sessions HTTP/1.1\r\n", strings.Repeat("A", 17) + " /Sessions HTTP/1.1\r\n", "G\x00T /Sessions HTTP/1.1\r\n",
	"GET /Sessions HTTP/1.1\r\nX", "GET /Sessions HTTP/1.10\r\n", "GET /Sessions HTTP/01.1\r\n",
	"GET /Sessions HTTP/1.1\r\n\r\n", "G-T /Sessions HTTP/1.1\r\n", "PRI * HTTP/2.0\r\n",
	"OPTIONS * HTTP/1.1\r\n", "CONNECT upstream:8096 HTTP/1.1\r\n", "CONNECT upstream.test:443 HTTP/1.1\r\n",
}

func TestBadTargets(t *testing.T) {
	for _, target := range syntaxTargets {
		if _, ok := parseTarget(t, target); ok {
			t.Errorf("%q parsed", target)
		}
	}
}

func TestBadLines(t *testing.T) {
	for _, raw := range syntaxLines {
		if _, ok := parseRequestLine([]byte(raw), false); ok {
			t.Errorf("%q parsed", raw)
		}
	}
}

func TestMethodsAndVersions(t *testing.T) {
	for _, c := range [][2]string{{"GET", "HTTP/1.0"}, {"GET", "HTTP/1.1"}, {"PROPFINDPROPFIND", "HTTP/1.1"}} {
		got, ok := parseRequestLine(line("/Sessions", c[0], c[1]), false)
		if !ok || got.Method != c[0] || got.Proto != c[1] || got.Path != "/Sessions" {
			t.Errorf("%s: %+v %v", c, got, ok)
		}
	}
}

func TestTargetLimits(t *testing.T) {
	path, query := "/"+strings.Repeat("a", 511), "/Sessions?"+strings.Repeat("x", 512)
	for _, c := range []struct {
		name   string
		target string
		ok     bool
	}{
		{"512-byte path", path, true}, {"513-byte path", path + "a", false},
		{"16 segments", strings.Repeat("/a", 16), true}, {"17 segments", strings.Repeat("/a", 17), false},
		{"16 segments in 512 bytes", strings.Repeat("/"+strings.Repeat("a", 31), 16), true},
		{"512-byte query", query, true}, {"513-byte query", query + "x", false},
		{"one underscore", "/_", true}, {"one hyphen", "/-", true}, {"one digit", "/0", true},
	} {
		if _, ok := parseTarget(t, c.target); ok != c.ok {
			t.Errorf("%s: parsed %v", c.name, ok)
		}
	}
}

func TestParsedFields(t *testing.T) {
	for _, c := range []struct {
		target   string
		path     string
		segments []string
		query    string
		hasQuery bool
		names    []string
	}{
		{"/SyStem/Ping?b=1&a&=z&&c=d=e", "/SyStem/Ping", []string{"SyStem", "Ping"}, "b=1&a&=z&&c=d=e", true, []string{"b", "a", "", "c"}},
		{"/Sessions", "/Sessions", []string{"Sessions"}, "", false, nil},
		{"/Sessions?", "/Sessions", []string{"Sessions"}, "", true, nil},
		{"/Sessions??x", "/Sessions", []string{"Sessions"}, "?x", true, []string{"?x"}},
	} {
		got, ok := parseTarget(t, c.target)
		if !ok || got.Method != "GET" || got.Path != c.path || !slices.Equal(got.Segments, c.segments) {
			t.Errorf("%q: %+v %v", c.target, got, ok)
		}
		if got.Query != c.query || got.HasQuery != c.hasQuery || !slices.Equal(got.QueryNames(), c.names) {
			t.Errorf("%q: query %q %v names %q", c.target, got.Query, got.HasQuery, got.QueryNames())
		}
	}
}

func TestQueryBytes(t *testing.T) {
	q := "AZaz09._~!$&'()*+,;=:@/?-"
	if got, ok := parseTarget(t, "/a?"+q); !ok || got.Query != q {
		t.Errorf("%+v %v", got, ok)
	}
}

func mustHead(t *testing.T, raw string) *Head {
	t.Helper()
	h, _, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("%q: %+v", raw, err)
	}
	if h == nil {
		t.Fatalf("%q: incomplete", raw)
	}
	return h
}

func headError(t *testing.T, raw string) *Error {
	t.Helper()
	h, _, err := Parse([]byte(raw))
	if err == nil {
		t.Fatalf("%q: no error (head %v)", raw, h != nil)
	}
	return err
}

func assertError(t *testing.T, raw string, status int, reason string) {
	t.Helper()
	err := headError(t, raw)
	if err.Status != status || err.Reason != reason {
		t.Errorf("%q: got %d %s, want %d %s", raw[:min(len(raw), 60)], err.Status, err.Reason, status, reason)
	}
}

func TestParseHead(t *testing.T) {
	raw := "GET /Sessions?x=1 HTTP/1.1\r\n" + host + "Authorization:  Example Token=\"a\" \r\nX-B:\r\nX-C: a \t b\r\n\r\nrest"
	h, rest, err := Parse([]byte(raw))
	if err != nil || h == nil {
		t.Fatalf("%+v %v", err, h)
	}
	want := []Field{{"Host", "gateway.test"}, {"Authorization", "Example Token=\"a\" "}, {"X-B", ""}, {"X-C", "a \t b"}}
	if !reflect.DeepEqual(h.Fields, want) {
		t.Errorf("fields %q", h.Fields)
	}
	if string(rest) != "rest" || h.Target.Path != "/Sessions" {
		t.Errorf("rest %q target %+v", rest, h.Target)
	}
	if got := h.Values("authorization"); len(got) != 1 || got[0] != want[1].Value {
		t.Errorf("Values %q", got)
	}
	if !h.Has("x-c") || h.Has("X-D") {
		t.Error("Has")
	}
}

func TestHeadBudget(t *testing.T) {
	head := func(size int, requestLine string) string {
		pad := size - len(requestLine) - len(host) - len("X-Pad: \r\n\r\n")
		raw := requestLine + host + "X-Pad: " + strings.Repeat("a-", pad/2) + strings.Repeat("a", pad%2) + "\r\n\r\n"
		if len(raw) != size {
			t.Fatalf("size %d", len(raw))
		}
		return raw
	}
	if MaxHeadBytes != 8192 {
		t.Fatal(MaxHeadBytes)
	}
	mustHead(t, head(8192, "GET /Sessions HTTP/1.1\r\n"))
	assertError(t, head(8193, "GET /Sessions HTTP/1.1\r\n"), 431, "headers_too_large")
	long := "GET /" + strings.Repeat("a-", 2000) + " HTTP/1.1\r\n"
	assertError(t, head(8192, long), 400, "syntax")
	assertError(t, head(8193, long), 431, "headers_too_large")
	only := "GET /" + strings.Repeat("a", 8180) + " HTTP/1.1\r\n"
	assertError(t, only+"\r\n", 431, "headers_too_large")
	assertError(t, "GET /Sessions HTTP/1.1\r\n"+host+"X(A): v\r\nX-Pad: "+strings.Repeat("a", 9000)+"\r\n\r\n", 431,
		"headers_too_large")
}

func TestHeadBudgetNoLineEnd(t *testing.T) {
	start := "GET /Sessions HTTP/1.1\r\nX-Pad: "
	assertError(t, start+strings.Repeat("a", MaxHeadBytes-len(start)), 431, "headers_too_large")
	h, _, err := Parse([]byte(start + strings.Repeat("a", MaxHeadBytes-len(start)-1)))
	if h != nil || err != nil {
		t.Errorf("one byte under the budget: head %v err %+v", h != nil, err)
	}
}

func TestBytesAfterHead(t *testing.T) {
	raw := "GET /Sessions HTTP/1.1\r\n" + host + "\r\n" + "GET /Auth/Keys HTTP/1.1\r\nX-Pad: " + strings.Repeat("a", 20000)
	h, rest, err := Parse([]byte(raw))
	if err != nil || h == nil || h.Target.Path != "/Sessions" {
		t.Fatalf("%+v", err)
	}
	if len(rest) != MaxHeadBytes-strings.Index(raw, "\r\n\r\n")-4 {
		t.Errorf("rest %d", len(rest))
	}
}

func TestHeaderLines(t *testing.T) {
	auth := "Authorization: Example Token=\"k\""
	start := "GET /Sessions HTTP/1.1\r\n" + host
	cases := map[string]string{
		"fold after a value":                   start + "Authorization: Example Client=\"x\",\r\n Token=\"k\"\r\n\r\n",
		"fold after an empty value":            start + "Authorization:\r\n " + auth + "\r\n\r\n",
		"tab fold after an empty value":        start + "Authorization:\r\n\t" + auth + "\r\n\r\n",
		"fold on another header":               start + auth + "\r\nX-A: v\r\n folded\r\n\r\n",
		"first line folded":                    "GET /Sessions HTTP/1.1\r\n X-A: v\r\n" + host + auth + "\r\n\r\n",
		"whitespace-only header line":          start + auth + "\r\n \r\n\r\n",
		"bare CR splits a line":                start + "X-A: v\r" + auth + "\r\n\r\n",
		"bare CR at a value end":               start + auth + "\r\nX-A: v\r\r\n\r\n",
		"bare CR hides a second Authorization": start + auth + "\r" + auth + "\r\n\r\n",
		"LF-only header lines":                 start + auth + "\n\n",
		"LF-only blank line":                   start + auth + "\r\n\n",
		"LF-only middle line":                  start + auth + "\r\nX-A: v\n\r\n",
		"CR CR LF blank line":                  start + auth + "\r\n\r\r\n",
		"mbox From first line":                 "GET /Sessions HTTP/1.1\r\nFrom x\r\n" + host + auth + "\r\n\r\n",
		"mbox From middle line":                start + auth + "\r\nFrom x\r\nX-A: v\r\n\r\n",
		"mbox From last line":                  start + auth + "\r\nFrom x\r\n\r\n",
		"mbox From with no name":               "GET /Sessions HTTP/1.1\r\nFrom \r\n" + host + auth + "\r\n\r\n",
		"no colon":                             start + "nocolon line\r\n\r\n",
		"empty name":                           start + ": empty-name\r\n\r\n",
		"space before the colon":               start + "X-A : spaced\r\n\r\n",
		"name outside the token grammar":       start + "X(A): v\r\n\r\n",
		"control byte in a value":              start + "X-A: a\x01b\r\n\r\n",
		"NUL in a value":                       start + "X-A: \x00\r\n\r\n",
		"DEL in a value":                       start + "X-A: a\x7f\r\n\r\n",
		"escape in a value":                    start + "Accept: text/\x1bhtml\r\n\r\n",
		"non-ASCII name":                       start + "X-\xe9: v\r\n\r\n",
	}
	for name, raw := range cases {
		err := headError(t, raw)
		if err.Status != 400 || err.Reason != "syntax" {
			t.Errorf("%s: %d %s", name, err.Status, err.Reason)
		}
	}
}

func TestAllowedHeaderLines(t *testing.T) {
	for _, extra := range []string{"From: user@example.org", "X-A: a \t b", "X-B:", "Fromx: y", "X-C: From x",
		"X-D: caf\xe9", "X-E:\tv", "!#$%&'*+.^_`|~0-9Az: v"} {
		mustHead(t, "GET /Sessions HTTP/1.1\r\n"+host+extra+"\r\n\r\n")
	}
}

func TestHeaderLineCount(t *testing.T) {
	var b strings.Builder
	b.WriteString("GET /Sessions HTTP/1.1\r\n" + host)
	for i := 0; i < 98; i++ {
		b.WriteString("X-" + strings.Repeat("a", i%5+1) + ": v\r\n")
	}
	ninetyNine := b.String()
	mustHead(t, ninetyNine+"\r\n")
	assertError(t, ninetyNine+"X-99: v\r\n\r\n", 431, "headers_too_large")
}

func TestBlankRequestLine(t *testing.T) {
	for _, first := range []string{"\r\n", " \r\n", " \t \r\n", "\t\r\n", "\x0b\r\n", "\x0c\r\n", "\x1c\r\n", "\x1f\r\n",
		"\x85\r\n", "\xa0\r\n", "\n", " \n"} {
		// nothing after the first line: the error comes before any header is read
		err := headError(t, first)
		if err.Status != 400 || err.Reason != "syntax" {
			t.Errorf("%q: %+v", first, err)
		}
	}
}

func TestFirstLineWaitsForHead(t *testing.T) {
	for _, first := range []string{"GET /Sessions HTTP/1.1 x\r\n", "x\r\n", "\x00\r\n", "\x1b\r\n"} {
		h, _, err := Parse([]byte(first))
		if h != nil || err != nil {
			t.Errorf("%q: %v %+v", first, h != nil, err)
		}
	}
}

func TestIncompleteHead(t *testing.T) {
	for _, raw := range []string{"", "GET /Sess", "GET /Sessions HTTP/1.1", "GET /Sessions HTTP/1.1\r\n",
		"GET /Sessions HTTP/1.1\r\n" + host, "GET /Sessions HTTP/1.1\r\n" + host + "X-A: v", "GET /Sessions HTTP/1.1\r\n" + host + "\r"} {
		l := NewLexer()
		n := copy(l.Free(), raw)
		if done, err := l.Advance(n); done || err != nil {
			t.Fatalf("%q: done %v err %+v", raw, done, err)
		}
	}
}

func TestRequestLineCheckTiming(t *testing.T) {
	refusal := func(raw string) (string, *Error) {
		t.Helper()
		l := NewLexer()
		_, err := l.Advance(copy(l.Free(), raw))
		if err == nil {
			t.Fatalf("%q: no error", raw)
		}
		return string(l.RequestLine()), err
	}
	line, err := refusal("GET //Sessions?AccessKey=x HTTP/1.1\r\n" + host + "\r\n")
	if err.Status != 400 || err.Target != nil || line != "GET //Sessions?AccessKey=x HTTP/1.1\r\n" {
		t.Errorf("%q %+v", line, err)
	}
	err = headError(t, "GET /Sessions?x=1 HTTP/1.1\r\n"+host+"X(A): v\r\n\r\n")
	if err.Target == nil || err.Target.Path != "/Sessions" || err.Target.Query != "x=1" {
		t.Errorf("a field error after a good request line keeps the target: %+v", err)
	}
	line, err = refusal("GET //x HTTP/1.1\r\n" + host + "X-A: v\r\n folded\r\n\r\n")
	if err.Target != nil || line != "GET //x HTTP/1.1\r\n" {
		t.Errorf("a line error keeps the raw request line: %q %+v", line, err)
	}
}

func TestHostRules(t *testing.T) {
	start := "GET /Sessions HTTP/1.1\r\n"
	assertError(t, start+"\r\n", 400, "host")
	assertError(t, start+host+host+"\r\n", 400, "host")
	assertError(t, start+"host: a\r\nHOST: a\r\n\r\n", 400, "host")
	for _, bad := range []string{"a b", "a/b", "a\"b", "a\\b", "a@b", "a#b", "a?b", "caf\xe9", "a\tb", "a{b}"} {
		assertError(t, start+"Host: "+bad+"\r\n\r\n", 400, "host")
	}
	for _, good := range []string{"gateway.test", "gateway.test:8096", "127.0.0.1:1", "[::1]:80", "", "a_b", " a ",
		"a!$&'()*+,;=~%-.:b"} {
		mustHead(t, start+"Host: "+good+"\r\n\r\n")
	}
	mustHead(t, "GET /Sessions HTTP/1.0\r\n\r\n")
	assertError(t, "GET /Sessions HTTP/1.0\r\n"+host+host+"\r\n", 400, "host")
	assertError(t, "GET /Sessions HTTP/1.0\r\nHost: a b\r\n\r\n", 400, "host")
}

func TestBodyFramingRules(t *testing.T) {
	start := "GET /Sessions HTTP/1.1\r\n" + host
	for _, bad := range []string{
		"Transfer-Encoding: identity\r\n", "Transfer-Encoding: gzip\r\n", "Transfer-Encoding: chunked, chunked\r\n",
		"Transfer-Encoding: gzip, chunked\r\n", "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
		"Transfer-Encoding:\r\n", "Content-Length: -1\r\n", "Content-Length: +3\r\n", "Content-Length: x\r\n",
		"Content-Length:\r\n", "Content-Length: 1 2\r\n", "Content-Length: 3\r\nContent-Length: 4\r\n",
		"Content-Length: \xb3\r\n", "Content-Length: 99999999999999999999\r\n", "Content-Length: 0x1\r\n",
		"Transfer-Encoding: chunked\r\nTrailer: X-A\r\n",
	} {
		assertError(t, start+bad+"\r\n", 400, "body")
	}
	for _, good := range []string{
		"Content-Length: 0\r\n", "Content-Length: 5\r\n", "Content-Length: 00\r\n", "Content-Length: 0 \r\n",
		"Content-Length: 0\r\nContent-Length: 0\r\n", "Content-Length: 3\r\nContent-Length:  3 \r\n",
		"Transfer-Encoding: chunked\r\n", "Transfer-Encoding: Chunked \r\n",
		"Transfer-Encoding: chunked\r\nContent-Length: 5\r\n", "Trailer: X-A\r\n",
	} {
		mustHead(t, start+good+"\r\n")
	}
	// http/1.0 transfer codings are ignored by the server's parser, so they reach the gateway's own body check
	mustHead(t, "GET /Sessions HTTP/1.0\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: x\r\n\r\n")
	assertError(t, "GET /Sessions HTTP/1.0\r\nContent-Length: x\r\n\r\n", 400, "body")
}

func TestExpectRules(t *testing.T) {
	start := "GET /Sessions HTTP/1.1\r\n" + host
	for _, bad := range []string{"foo", "100-continue-x", "x100-continue", "200-ok", "100-continu"} {
		assertError(t, start+"Expect: "+bad+"\r\n\r\n", 417, "expect")
	}
	for _, good := range []string{"100-continue", "100-Continue", "foo, 100-continue", "100-continue,foo", ""} {
		mustHead(t, start+"Expect: "+good+"\r\n\r\n")
	}
	// only the first Expect field counts, as in the server's parser
	mustHead(t, start+"Expect: 100-continue\r\nExpect: foo\r\n\r\n")
	assertError(t, start+"Expect: foo\r\nExpect: 100-continue\r\n\r\n", 417, "expect")
}

func TestLexerSplits(t *testing.T) {
	raw := []byte("GET /Sessions HTTP/1.1\r\n" + host + "Authorization: Example Token=\"k\"\r\nX-A: v\r\n\r\nbody")
	want, wantRest, _ := Parse(raw)
	for split := 1; split < len(raw); split++ {
		l := NewLexer()
		var done bool
		var err *Error
		for _, part := range [][]byte{raw[:split], raw[split:]} {
			for len(part) > 0 && !done && err == nil {
				n := copy(l.Free(), part)
				part = part[n:]
				done, err = l.Advance(n)
			}
		}
		if err != nil || !done {
			t.Fatalf("split %d: done %v err %+v", split, done, err)
		}
		// reads stop at the head, so the lexer holds a prefix of what follows it
		if !reflect.DeepEqual(l.Head(), want) || !bytes.HasPrefix(wantRest, l.Rest()) {
			t.Fatalf("split %d differs", split)
		}
	}
}

func TestRawParts(t *testing.T) {
	str := func(s string) *string { return &s }
	cases := []struct {
		line   string
		method *string
		path   string
	}{
		{"GET //x HTTP/1.1\r\n", str("GET"), "//x"}, {"PROPFINDPROPFIND //x HTTP/1.1\r\n", str("PROPFINDPROPFIND"), "//x"},
		{"PROPFINDPROPFINDX //x HTTP/1.1\r\n", nil, "//x"}, {"get //x HTTP/1.1\r\n", nil, "//x"},
		{"G\x1bT //x HTTP/1.1\r\n", nil, "//x"}, {"G\x00T /x HTTP/1.1\r\n", nil, "/x"}, {"GET\x7f /x HTTP/1.1\r\n", nil, "/x"},
		{"G-T /x HTTP/1.1\r\n", nil, "/x"}, {" GET /x HTTP/1.1\r\n", nil, "GET"}, {"\xc9T /x HTTP/1.1\r\n", nil, "/x"},
		{"G\"}{ /x HTTP/1.1\r\n", nil, "/x"}, {"GET\t//x HTTP/1.1\r\n", str("GET"), "//x"},
		{"GET\x0b//x HTTP/1.1\r\n", str("GET"), "//x"}, {"GET //x?a HTTP/1.1\r\n", str("GET"), "//x"},
		{"GET //x#a HTTP/1.1\r\n", str("GET"), "//x"}, {"GET //x\ta HTTP/1.1\r\n", str("GET"), "//x"},
		{"GET //x\x0ba HTTP/1.1\r\n", str("GET"), "//x"}, {"GET //x\x1ca HTTP/1.1\r\n", str("GET"), "//x"},
		{"GET //x\x85a HTTP/1.1\r\n", str("GET"), "//x"}, {"GET //x\xa0a HTTP/1.1\r\n", str("GET"), "//x"},
		{"GET  //x HTTP/1.1\r\n", str("GET"), "//x"}, {"GET\r\n", str("GET"), ""}, {"GET //x?\r\n", str("GET"), "//x"},
		{"GET ?x\r\n", str("GET"), ""}, {"", nil, ""}, {" \r\n", nil, ""},
	}
	for _, c := range cases {
		m, p := RawParts([]byte(c.line))
		if (m == nil) != (c.method == nil) || m != nil && *m != *c.method || p != c.path {
			t.Errorf("%q: %v %q", c.line, m, p)
		}
	}
}

func FuzzRequestLine(f *testing.F) {
	for _, s := range append(append([]string{}, syntaxLines...), "GET /Sessions HTTP/1.1\r\n",
		"GET /a/b?c=d&e HTTP/1.0\r\n", "HEAD /x?? HTTP/1.1\r\n") {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, ok := parseRequestLine(raw, false)
		if !ok {
			return
		}
		rebuilt := got.Method + " " + got.Path
		if got.HasQuery {
			rebuilt += "?" + got.Query
		}
		if rebuilt+" "+got.Proto+"\r\n" != string(raw) {
			t.Fatalf("round trip %q", raw)
		}
		if len(got.Path) > MaxPathBytes || len(got.Query) > MaxQueryBytes || len(got.Segments) > MaxSegments {
			t.Fatalf("limits %q", raw)
		}
		for _, s := range got.Segments {
			if s == "" || strings.ContainsAny(s, ".%/") {
				t.Fatalf("segment %q", s)
			}
		}
		if strings.ContainsAny(got.Query, "%# \"\\") {
			t.Fatalf("query %q", got.Query)
		}
	})
}

func FuzzHead(f *testing.F) {
	f.Add([]byte("GET /Sessions HTTP/1.1\r\n"+host+"Authorization: Example Token=\"k\"\r\n\r\n"), uint16(7))
	f.Add([]byte("GET /Sessions HTTP/1.1\r\n"+host+"X-A: v\r\n folded\r\n\r\n"), uint16(30))
	f.Add([]byte("GET /Sessions HTTP/1.0\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\nx"), uint16(1))
	f.Add([]byte("\r\n"), uint16(0))
	f.Fuzz(func(t *testing.T, raw []byte, split uint16) {
		h, rest, err := Parse(raw)
		l := NewLexer()
		var done bool
		var lerr *Error
		cut := int(split) % (len(raw) + 1)
		for _, part := range [][]byte{raw[:cut], raw[cut:]} {
			for len(part) > 0 && !done && lerr == nil && len(l.Free()) > 0 {
				n := copy(l.Free(), part)
				part = part[n:]
				done, lerr = l.Advance(n)
			}
		}
		if !reflect.DeepEqual(err, lerr) {
			t.Fatalf("split %d: %+v vs %+v", cut, err, lerr)
		}
		lf := bytes.IndexByte(raw[:min(len(raw), MaxHeadBytes)], '\n')
		if line := l.RequestLine(); !bytes.Equal(line, raw[:lf+1]) {
			t.Fatalf("split %d: request line %q", cut, line)
		}
		if h == nil {
			if done {
				t.Fatalf("split %d completed alone", cut)
			}
			return
		}
		if !done || !reflect.DeepEqual(h, l.Head()) || !bytes.HasPrefix(rest, l.Rest()) {
			t.Fatalf("split %d differs", cut)
		}
		if bytes.Index(raw, []byte("\r\n\r\n"))+4 > MaxHeadBytes || len(h.Fields) > MaxLines-1 {
			t.Fatalf("limits")
		}
		for _, fl := range h.Fields {
			if strings.ContainsAny(fl.Value, "\r\n\x00\x7f") || fl.Name == "" || strings.ContainsAny(fl.Name, " :\t") {
				t.Fatalf("field %q", fl)
			}
		}
	})
}
