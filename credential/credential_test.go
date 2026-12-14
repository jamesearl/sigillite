package credential

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func key(label string) string {
	sum := sha256.Sum256([]byte(label))
	return hex.EncodeToString(sum[:])
}

var (
	k      = key("sigillite throwaway consumer key")
	scheme = SchemeParams{Header: "Authorization", Scheme: "Example", Param: "Token"}
)

func ex(params string) string { return "Example " + params }

func extract(values ...string) (string, *Failure) {
	return scheme.Extract(values)
}

func TestClientShapes(t *testing.T) {
	for _, v := range []string{
		ex(`Client="Consumer", Device="Consumer", DeviceId="consumer", Version="0.0.1", Token="` + k + `"`),
		ex(`Token="` + k + `"`), ex(`Client="", Token="` + k + `"`), ex(`Token="` + k + `", Client="x y=z,"`),
		ex(`A="!#$%&'()*+,-./0123456789:;<=>?@[]^_` + "`" + `{|}~ ", Token="` + k + `"`),
		`EXAMPLE Token="` + k + `"`, `eXaMpLe Token="` + k + `"`,
	} {
		got, f := extract(v)
		if f != nil || got != k {
			t.Errorf("%q: %q %+v", v, got, f)
		}
	}
}

func TestHeaderValueCount(t *testing.T) {
	v := ex(`Token="` + k + `"`)
	for _, c := range []struct {
		values []string
		want   Failure
	}{
		{nil, Failure{401, "no_token"}}, {[]string{v, v}, Failure{400, "dup_auth"}}, {[]string{v, ""}, Failure{400, "dup_auth"}},
	} {
		if _, f := extract(c.values...); f == nil || *f != c.want {
			t.Errorf("%q: %+v", c.values, f)
		}
	}
}

// the malformed values of the grammar, with the test scheme
func TestMalformedHeader(t *testing.T) {
	pct := ""
	for _, c := range k {
		pct += "%" + hex.EncodeToString([]byte{byte(c)})
	}
	cases := []string{
		"Bearer " + k, "Basic dXNlcjpwYXNz", `Other Token="` + k + `"`, ex(`Token=""`), ex(`Token=` + k),
		ex(`Token="` + k[:63] + `"`), ex(`Token="` + k + `0"`), ex(`Token="` + strings.ToUpper(k) + `"`),
		ex(`Token="` + pct + `"`), ex(`Token="%30` + k[1:] + `"`), ex(`Client="x, Token=\"` + k + `\""`),
		ex(`Token="` + k + `", Token="` + k + `"`), ex(`Token="` + k + `", token="` + k + `"`), ex(`token="` + k + `"`),
		ex(`TOKEN="` + k + `"`), ex(`Token="` + k + `" x`), ex(`Token="` + k + `",`), ex(`Token="` + k + `", `),
		ex(`Token="` + k + `" `), "Example  " + `Token="` + k + `"`, `Example,Token="` + k + `"`,
		ex(`Client="x",Token="` + k + `"`), ex(`Client="x" , Token="` + k + `"`), ex(`Token='` + k + `'`),
		ex(`Token="` + k + ` "`), ex(`Token=" ` + k + `"`), "Example", "Example ", "", " " + ex(`Token="`+k+`"`),
		`ExampleX Token="` + k + `"`, `Exam ple Token="` + k + `"`, ex(`Tok-en="` + k + `"`),
		ex(`Tok_en="` + k + `", Token="` + k + `"`), ex(`Token="` + k + `"` + "\n"), ex(`Token="` + k + `"` + "\x00"),
		ex(`Token="` + k[:63] + "\xc3\xa9" + `"`), ex("Client=\"\x01\", Token=\"" + k + `"`),
		ex("Client=\"\xe9\", Token=\"" + k + `"`), ex(`Token="` + k + "\n" + `"`), ex(`Client="x"`),
		ex(`=""; Token="` + k + `"`), ex(`Token = "` + k + `"`), ex(`Token:"` + k + `"`),
		"Example\t" + `Token="` + k + `"`, ex(`Token="`+k+`"`) + "\r\n X=\"y\"", ex(`Token="` + strings.Repeat("g", 64) + `"`),
		"Exampl\xe9 " + `Token="` + k + `"`, "EXAMPL\u1d07 " + `Token="` + k + `"`, ex(`Token="` + k + `"` + "\t"),
		ex(`Client="a\"b", Token="` + k + `"`), ex(`Client="a\b", Token="` + k + `"`), ex(`Client="x"` + ", , " + `Token="` + k + `"`),
		ex(`Token="` + k + `"` + `, Client="x"` + ","),
	}
	for _, v := range cases {
		if _, f := extract(v); f == nil || *f != (Failure{401, "bad_token"}) {
			t.Errorf("%q: %+v", v, f)
		}
	}
	folds := SchemeParams{Header: "Authorization", Scheme: "Token", Param: "Key"}
	if _, f := folds.Extract([]string{"To\u212aen " + `Key="` + k + `"`}); f == nil || *f != (Failure{401, "bad_token"}) {
		t.Errorf("%+v", f)
	}
}

func TestLongValueSpeed(t *testing.T) {
	for _, v := range []string{"Example " + strings.Repeat("A", 60000), ex(strings.Repeat(`a="", `, 6000) + `Token="` + k + `"`),
		ex(`a="` + strings.Repeat(",", 60000) + `", Token="` + k + `"`), ex(strings.Repeat(", ", 30000)),
		ex(strings.Repeat(`a="`, 20000))} {
		started := time.Now()
		extract(v)
		if time.Since(started) > time.Second {
			t.Errorf("%d bytes took %v", len(v), time.Since(started))
		}
	}
}

func TestParamNameCase(t *testing.T) {
	s := SchemeParams{Header: "Authorization", Scheme: "Example", Param: "ApiToken"}
	if got, f := s.Extract([]string{ex(`ApiToken="` + k + `"`)}); f != nil || got != k {
		t.Errorf("%+v", f)
	}
	for _, v := range []string{ex(`Token="` + k + `"`), ex(`apitoken="` + k + `"`), ex(`ApiToken="` + k + `", APITOKEN="x"`)} {
		if _, f := s.Extract([]string{v}); f == nil || f.Reason != "bad_token" {
			t.Errorf("%q: %+v", v, f)
		}
	}
}

func TestParseParams(t *testing.T) {
	pairs, ok := ParseParams(`A="1", b="", C="x y"`)
	if !ok || len(pairs) != 3 || pairs[2] != [2]string{"C", "x y"} || pairs[1] != [2]string{"b", ""} {
		t.Fatalf("%q %v", pairs, ok)
	}
	for _, bad := range []string{"", `A="1",`, `A="1", `, `A="1",B="2"`, `A="1"  ,B="2"`, `A=1`, `A="1`, `="1"`, `A1="x"`,
		`A="x"B="y"`, ` A="x"`, `A ="x"`} {
		if _, ok := ParseParams(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestRefusedForms(t *testing.T) {
	r, err := NewRefuse([]string{"X-Example-Token", "X-Legacy-Token", "X-Example-Authorization"}, []string{"AccessKey", "access_key"})
	if err != nil {
		t.Fatal(err)
	}
	present := func(names ...string) func(string) bool {
		return func(n string) bool {
			for _, x := range names {
				if strings.EqualFold(x, n) {
					return true
				}
			}
			return false
		}
	}
	cases := []struct {
		headers []string
		query   []string
		want    string
	}{
		{[]string{"x-example-token"}, nil, "X-Example-Token"}, {[]string{"X-EXAMPLE-TOKEN"}, nil, "X-Example-Token"},
		{[]string{"X-Legacy-Token"}, nil, "X-Legacy-Token"}, {[]string{"X-Example-Authorization"}, nil, "X-Example-Authorization"},
		{[]string{"X-Example-Authorization", "X-Example-Token"}, nil, "X-Example-Token"},
		{nil, []string{"AccessKey"}, "AccessKey"}, {nil, []string{"accesskey"}, "AccessKey"},
		{nil, []string{"ACCESS_KEY"}, "access_key"}, {nil, []string{"access_key"}, "access_key"},
		{nil, []string{"a", "AccessKey"}, "AccessKey"}, {nil, []string{"Access_Key"}, "access_key"},
		{[]string{"X-Legacy-Token"}, []string{"AccessKey"}, "X-Legacy-Token"},
		{nil, []string{"access_key", "AccessKey"}, "access_key"},
	}
	for _, c := range cases {
		got, ok := r.Form(present(c.headers...), c.query)
		if !ok || got != c.want {
			t.Errorf("%v %v: %q %v", c.headers, c.query, got, ok)
		}
	}
	for _, q := range [][]string{nil, {""}, {"showHiddenItems"}, {"x", "x"}, {"AccessKeys"}, {"access-key"}, {"Access_Keyx"}} {
		if got, ok := r.Form(present("X-Other"), q); ok {
			t.Errorf("%v: %q", q, got)
		}
	}
}

func TestRefuseBadNames(t *testing.T) {
	for _, c := range []struct{ headers, query []string }{
		{[]string{"X-A", "x-a"}, nil}, {nil, []string{"Key", "KEY"}}, {[]string{"X A"}, nil}, {[]string{""}, nil},
		{nil, []string{""}}, {nil, []string{"a=b"}}, {nil, []string{"a&b"}}, {[]string{"X:A"}, nil},
	} {
		if _, err := NewRefuse(c.headers, c.query); err == nil {
			t.Errorf("%v %v accepted", c.headers, c.query)
		}
	}
	if _, err := NewRefuse(nil, nil); err != nil {
		t.Errorf("empty lists: %v", err)
	}
}

func TestTemplate(t *testing.T) {
	for _, c := range []struct{ template, consumer, key, want string }{
		{`Example Client="sigillite", Device="{consumer}", DeviceId="sigillite-{consumer}", Token="{key}"`, "alpha", "K123",
			`Example Client="sigillite", Device="alpha", DeviceId="sigillite-alpha", Token="K123"`},
		{"{key}", "c", "K", "K"},
		{`X Device="{consumer}", Token="{key}"`, "{key}", "{consumer}{key}", `X Device="{key}", Token="{consumer}{key}"`},
	} {
		tpl, err := ParseTemplate(c.template)
		if err != nil {
			t.Errorf("%q: %v", c.template, err)
			continue
		}
		if got := tpl.Render(c.consumer, c.key); got != c.want {
			t.Errorf("%q: %q", c.template, got)
		}
	}
	for _, bad := range []string{"", "Token", "{key}{key}", "{key} {key}", "{consumer}", "{Key}", "{key", "key}", "{}",
		"{key} {other}", "{{key}}", "{ key}", "a\x01{key}", "a\n{key}", "caf\xe9 {key}", "{key}\x7f", "{key}}", "{{key}"} {
		if _, err := ParseTemplate(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func FuzzSchemeParams(f *testing.F) {
	for _, s := range []string{ex(`Token="` + k + `"`), ex(`Client="x", Token="` + k + `"`), ex(`Token="` + k + `", Token="` + k + `"`),
		"Example", ex(`a="`), "Bearer x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		got, fail := scheme.Extract([]string{v})
		if fail != nil {
			if fail.Status != 401 || fail.Reason != "bad_token" {
				t.Fatalf("%+v", fail)
			}
			return
		}
		if !ValidToken(got) || !strings.Contains(v, `Token="`+got+`"`) {
			t.Fatalf("token %q from %q", got, v)
		}
		if prefix := "Example "; !strings.EqualFold(v[:len(prefix)], prefix) {
			t.Fatalf("scheme %q", v)
		}
	})
}

func FuzzTemplate(f *testing.F) {
	for _, s := range []string{"Bearer {key}", `X Client="{consumer}", Token="{key}"`, "{key}{consumer}{key}", "{"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		tpl, err := ParseTemplate(s)
		if err != nil {
			return
		}
		out := tpl.Render("consumer-id", "KEYVALUE")
		if strings.Count(out, "KEYVALUE") != strings.Count(s, "KEYVALUE")+1 {
			t.Fatalf("%q renders %q", s, out)
		}
		for i := 0; i < len(out); i++ {
			if out[i] < 0x20 || out[i] > 0x7e {
				t.Fatalf("byte %#x", out[i])
			}
		}
	})
}
