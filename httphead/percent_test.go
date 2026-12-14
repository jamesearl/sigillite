package httphead

import (
	"reflect"
	"strings"
	"testing"
)

func parsePercent(target string) (Target, bool) {
	return parseRequestLine(line(target, "GET", "HTTP/1.1"), true)
}

func TestPercentInQuery(t *testing.T) {
	for _, target := range []string{"/a?x=%3A", "/a?%41=1", "/a?x=%", "/a?x=%G1", "/a?%", "/a?x=%00", "/a?x=%%", "/a?%3D=%26",
		"/Sessions?%41ccessKey=x", "/Sessions?Access%4Bey=x", "/a?x=2030-11-01T00%3A00%3A00.000Z"} {
		if _, ok := parseTarget(t, target); ok {
			t.Errorf("%q parsed without percent", target)
		}
		got, ok := parsePercent(target)
		if !ok || got.Query != strings.SplitN(target, "?", 2)[1] || !got.HasQuery {
			t.Errorf("%q: %+v %v", target, got, ok)
		}
	}
}

func TestPercentInPath(t *testing.T) {
	for _, target := range []string{"/%53essions?x=1", "/a%2F?x=%41", "/a%?x", "/%", "/a/%2e%2e/b?x=1", "/a%3Fb=1"} {
		if _, ok := parsePercent(target); ok {
			t.Errorf("%q parsed", target)
		}
	}
}

// percent is the one byte the variant adds: for every other byte the variant and the plain parser agree
func TestPercentVariant(t *testing.T) {
	for _, b := range []string{"\"", "<", ">", "\\", "{", "}", "|", "^", "`", "#", " ", "[", "]", "\x00", "\x01", "\x7f",
		"\xe9", "\t"} {
		if _, ok := parsePercent("/a?x=%41" + b); ok {
			t.Errorf("%q parsed", b)
		}
	}
	for b := 0; b < 256; b++ {
		target := "/a?x=" + string([]byte{byte(b)})
		_, plain := parseTarget(t, target)
		_, pct := parsePercent(target)
		if plain != pct && b != '%' || b == '%' && (plain || !pct) {
			t.Errorf("byte %#x: plain %v percent %v", b, plain, pct)
		}
	}
}

func TestPercentQueryLength(t *testing.T) {
	q := strings.Repeat("%41", 170) + "xy"
	if len(q) != 512 {
		t.Fatal(len(q))
	}
	if got, ok := parsePercent("/a?" + q); !ok || got.Query != q {
		t.Error("512-byte query refused")
	}
	if _, ok := parsePercent("/a?" + q + "x"); ok {
		t.Error("513-byte query parsed")
	}
}

func TestVariantsAgree(t *testing.T) {
	for _, target := range append(append([]string{}, syntaxTargets...), "/Sessions", "/a?b=1&c", "/a??x", "/a?", "/a/b?c=d=e") {
		a, okA := parseTarget(t, target)
		b, okB := parsePercent(target)
		_, query, _ := strings.Cut(target, "?")
		if strings.Contains(query, "%") {
			continue
		}
		if okA != okB || !reflect.DeepEqual(a, b) {
			t.Errorf("%q: %v %v", target, okA, okB)
		}
	}
}

// lexes raw with the hook given and counts how often the lexer asks it
func lexWith(t *testing.T, raw string, allow *bool) (*Head, *Error, int) {
	t.Helper()
	l := NewLexer()
	calls := 0
	if allow != nil {
		l.QueryPercent = func() bool { calls++; return *allow }
	}
	var done bool
	var err *Error
	for i := 0; i < len(raw) && !done && err == nil; i++ {
		n := copy(l.Free(), raw[i:i+1])
		done, err = l.Advance(n)
	}
	if !done && err == nil {
		t.Fatalf("%q: incomplete", raw)
	}
	return l.Head(), err, calls
}

func TestLexerPercentTiming(t *testing.T) {
	yes, no := true, false
	raw := "GET /a?x=%3A HTTP/1.1\r\n" + host + "\r\n"
	if h, err, calls := lexWith(t, raw, &yes); err != nil || h.Target.Query != "x=%3A" || calls != 1 {
		t.Errorf("allowed: %+v %d", err, calls)
	}
	for _, allow := range []*bool{&no, nil} {
		if _, err, calls := lexWith(t, raw, allow); err == nil || err.Status != 400 || err.Reason != "syntax" || allow != nil && calls != 1 {
			t.Errorf("refused: %+v %d", err, calls)
		}
	}
	// asked once whatever the head holds, a request line off grammar included
	for _, r := range []string{"GET /a HTTP/1.1\r\n" + host + "\r\n", "GET //a?x=%41 HTTP/1.1\r\n" + host + "\r\n",
		"GET /a?x=1 HTTP/1.1\r\n\r\n"} {
		if _, _, calls := lexWith(t, r, &yes); calls != 1 {
			t.Errorf("%q: %d calls", r, calls)
		}
	}
	// a head refused before its blank line never asks
	for _, r := range []string{"GET /a?x=%41 HTTP/1.1\r\n" + host + "X-A: v\r\n folded\r\n\r\n", "GET /a HTTP/1.1\r\nX-A: v\n\r\n"} {
		if _, err, calls := lexWith(t, r, &yes); err == nil || calls != 0 {
			t.Errorf("%q: %+v %d calls", r, err, calls)
		}
	}
}

// the percent rule sits where the request line grammar does: before the field, Host, framing and Expect rules
func TestPercentRefusalOrder(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		tail   string
		status int
		reason string
	}{{"\r\n", 400, "host"}, {host + "X(A): v\r\n\r\n", 400, "syntax"}, {host + "Content-Length: x\r\n\r\n", 400, "body"},
		{host + "Expect: foo\r\n\r\n", 417, "expect"}} {
		raw := "GET /a?x=%41 HTTP/1.1\r\n" + c.tail
		if _, err, _ := lexWith(t, raw, &no); err == nil || err.Status != 400 || err.Reason != "syntax" || err.Target != nil {
			t.Errorf("%q refused: %+v", c.tail, err)
		}
		if _, err, _ := lexWith(t, raw, &yes); err == nil || err.Status != c.status || err.Reason != c.reason || err.Target == nil {
			t.Errorf("%q allowed: %+v", c.tail, err)
		}
	}
}

// the percent variant accepts what the plain one does, identically, and adds only queries holding `%`
func FuzzRequestLinePercent(f *testing.F) {
	for _, s := range []string{"GET /a?x=%3A HTTP/1.1\r\n", "GET /a?%%%% HTTP/1.1\r\n", "GET /%41?x HTTP/1.1\r\n",
		"GET /Sessions HTTP/1.1\r\n", "GET /a?x=1&y=%G1 HTTP/1.0\r\n", "GET /a?" + strings.Repeat("%", 512) + " HTTP/1.1\r\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		plain, okPlain := parseRequestLine(raw, false)
		pct, okPct := parseRequestLine(raw, true)
		if okPlain && (!okPct || !reflect.DeepEqual(plain, pct)) {
			t.Fatalf("%q: the plain parse is not kept", raw)
		}
		if !okPct {
			return
		}
		if !okPlain && !strings.Contains(pct.Query, "%") {
			t.Fatalf("%q: refused plain without a percent in the query", raw)
		}
		if strings.Contains(pct.Path, "%") || len(pct.Query) > MaxQueryBytes {
			t.Fatalf("%q: %+v", raw, pct)
		}
		rebuilt := pct.Method + " " + pct.Path
		if pct.HasQuery {
			rebuilt += "?" + pct.Query
		}
		if rebuilt+" "+pct.Proto+"\r\n" != string(raw) {
			t.Fatalf("round trip %q", raw)
		}
	})
}
