package credential

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/httphead"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func one(v string) []string { return []string{v} }

func TestHeaderTokenWithoutScheme(t *testing.T) {
	if got, f := HeaderToken(one(k), ""); f != nil || got != k {
		t.Errorf("%q %+v", got, f)
	}
	if _, f := HeaderToken(nil, ""); f == nil || *f != (Failure{401, "no_token"}) {
		t.Errorf("%+v", f)
	}
	for _, values := range [][]string{{k, k}, {k, ""}, {"", ""}, {k, wrong()}} {
		if _, f := HeaderToken(values, ""); f == nil || *f != (Failure{400, "dup_auth"}) {
			t.Errorf("%q: %+v", values, f)
		}
	}
	for _, v := range []string{"", k + " ", k + "\t", " " + k, strings.ToUpper(k), k[:63], k + "0", "Bearer " + k, `"` + k + `"`,
		k[:63] + "\xc3", k[:62] + "\xc3\xa9", strings.Repeat("g", 64), k + "\x00", "%" + k[1:]} {
		if _, f := HeaderToken(one(v), ""); f == nil || *f != (Failure{401, "bad_token"}) {
			t.Errorf("%q: %+v", v, f)
		}
	}
}

func wrong() string { return key("sigillite throwaway wrong key") }

func TestHeaderTokenWithScheme(t *testing.T) {
	for _, s := range []string{"Bearer", "bearer", "BEARER", "bEaReR"} {
		if got, f := HeaderToken(one(s+" "+k), "Bearer"); f != nil || got != k {
			t.Errorf("%s: %q %+v", s, got, f)
		}
	}
	for _, v := range []string{"Bearer  " + k, "Bearer\t" + k, "Bearer", "Bearer ", "Bearer" + k, " Bearer " + k, "Bearer " + k + " ",
		"Bearer " + k + "\t", "Token " + k, "Bearer: " + k, "Bearer=" + k, "Bearer " + k + " " + k, "Basic " + k, k,
		"Bearer " + strings.ToUpper(k), "Bearer " + k[:63], "Bearer, " + k, "Bearerx " + k, "Bear er " + k, "Bearer\u00a0" + k,
		"Bear\u0435r " + k, "BEARER\x00 " + k, "Bearer " + b64("user:"+k)} {
		if _, f := HeaderToken(one(v), "Bearer"); f == nil || *f != (Failure{401, "bad_token"}) {
			t.Errorf("%q: %+v", v, f)
		}
	}
	// the scheme folds ASCII letters only: the kelvin sign and the long s fold to k and s under unicode rules
	for _, v := range []string{"\u212aey " + k, "Ke\u017f " + k} {
		scheme := "Key"
		if strings.Contains(v, "\u017f") {
			scheme = "Kes"
		}
		if _, f := HeaderToken(one(v), scheme); f == nil || f.Reason != "bad_token" {
			t.Errorf("%q: %+v", v, f)
		}
	}
}

type queryCase struct {
	query        string
	hasQuery     bool
	token        string
	rest         string
	restHasQuery bool
	fail         *Failure
}

func TestQueryToken(t *testing.T) {
	noToken, dup, bad := &Failure{401, "no_token"}, &Failure{400, "dup_auth"}, &Failure{401, "bad_token"}
	for _, c := range []queryCase{
		{"apikey=" + k, true, k, "", false, nil},
		{"apikey=" + k + "&x=1", true, k, "x=1", true, nil},
		{"x=1&apikey=" + k, true, k, "x=1", true, nil},
		{"a=1&apikey=" + k + "&b=2&c", true, k, "a=1&b=2&c", true, nil},
		{"APIKEY=" + k, true, k, "", false, nil},
		{"ApiKey=" + k, true, k, "", false, nil},
		{"&apikey=" + k, true, k, "", true, nil},
		{"apikey=" + k + "&", true, k, "", true, nil},
		{"apikey=" + k + "&&x", true, k, "&x", true, nil},
		{"x=apikey&apikey=" + k, true, k, "x=apikey", true, nil},
		{"apikey=" + k + "&apikey=" + k, true, "", "", false, dup},
		{"apikey=" + k + "&APIKEY=" + wrong(), true, "", "", false, dup},
		{"apikey&apikey=" + k, true, "", "", false, dup},
		{"apikey", true, "", "", false, bad},
		{"apikey=", true, "", "", false, bad},
		{"apikey=" + strings.ToUpper(k), true, "", "", false, bad},
		{"apikey=" + k + "=", true, "", "", false, bad},
		{"apikey==" + k, true, "", "", false, bad},
		{"apikey=" + k + "+", true, "", "", false, bad},
		{"apikey=" + k[:63], true, "", "", false, bad},
		{fmt.Sprintf("apikey=%%%02x", k[0]) + k[1:], true, "", "", false, bad},
		{"apikey=" + k + ";x=1", true, "", "", false, bad},
		{"", false, "", "", false, noToken},
		{"", true, "", "", false, noToken},
		{"x=1", true, "", "", false, noToken},
		{"apikeyx=" + k, true, "", "", false, noToken},
		{"xapikey=" + k, true, "", "", false, noToken},
		{"api_key=" + k, true, "", "", false, noToken},
		{"=" + k, true, "", "", false, noToken},
		{"x=apikey=" + k, true, "", "", false, noToken},
		{"apikey;x=" + k, true, "", "", false, noToken},
		{"api\u212aey=" + k, true, "", "", false, noToken},
	} {
		token, rest, has, f := QueryToken(c.query, c.hasQuery, "apikey")
		if c.fail != nil {
			if f == nil || *f != *c.fail {
				t.Errorf("%q: %+v", c.query, f)
			}
			continue
		}
		if f != nil || token != c.token || rest != c.rest || has != c.restHasQuery {
			t.Errorf("%q: %q %q %v %+v", c.query, token, rest, has, f)
		}
	}
}

func TestBasic(t *testing.T) {
	for _, c := range []struct{ value, user string }{
		{"Basic " + b64("consumer:"+k), "consumer"}, {"basic " + b64("consumer:"+k), "consumer"}, {"BASIC " + b64("consumer:"+k), "consumer"},
		{"Basic " + b64(":"+k), ""}, {"Basic " + b64("a b:"+k), "a b"}, {"Basic " + b64("caf\xc3\xa9:"+k), "caf\xc3\xa9"},
		{"Basic " + b64("x:"+k), "x"}, {"Basic " + b64("xy:"+k), "xy"}, {"Basic " + b64("xyz:"+k), "xyz"},
	} {
		user, token, f := Basic(one(c.value))
		if f != nil || user != c.user || token != k {
			t.Errorf("%q: %q %q %+v", c.value, user, token, f)
		}
	}
}

func TestBasicStrictBase64(t *testing.T) {
	// "consum:" plus 64 bytes is 71 bytes, so its encoding ends in one padding byte; "xy:" plus 64 is 67, two
	good := b64("consum:" + k)
	two := b64("xy:" + k)
	if !strings.HasSuffix(good, "=") || strings.HasSuffix(good, "==") || !strings.HasSuffix(two, "==") {
		t.Fatalf("fixture padding %q %q", good, two)
	}
	flipped := two[:len(two)-3] + string(two[len(two)-3]+1) + "=="
	if d, err := base64.StdEncoding.DecodeString(flipped); err != nil || string(d) != "xy:"+k {
		t.Fatalf("the padding-bits fixture is not a lenient decode: %v", err)
	}
	cases := []string{
		strings.TrimRight(good, "="), strings.TrimRight(two, "="), strings.TrimRight(two, "=") + "=", good + "=", good + "==",
		good[:10] + "=" + good[10:], good[:10] + " " + good[10:], good[:10] + "\t" + good[10:], good[:10] + "\r\n" + good[10:],
		good[:10] + "\n" + good[10:], good + "\n", good + " ", " " + good, good + "\r", flipped,
		strings.NewReplacer("+", "-", "/", "_").Replace(b64("\xfb\xff:" + k)), good[:len(good)-1] + "\xc3\xa9",
		"\xc3\xa9" + good, good[:4] + "*" + good[5:], "=" + good, good[:len(good)-1] + "%3D",
	}
	if !strings.ContainsAny(b64("\xfb\xff:"+k), "+/") {
		t.Fatal("the url-alphabet fixture has no + or /")
	}
	for _, v := range cases {
		if _, _, f := Basic(one("Basic " + v)); f == nil || *f != (Failure{401, "bad_token"}) {
			t.Errorf("%q: %+v", v, f)
		}
	}
}

func TestBasicMalformed(t *testing.T) {
	for _, v := range []string{"Basic", "Basic ", "Basic  " + b64("c:"+k), "Basic\t" + b64("c:"+k), "Bearer " + b64("c:"+k),
		"Basic " + b64(k), "Basic " + b64("c:"), "Basic " + b64("c:"+strings.ToUpper(k)), "Basic " + b64("c:"+k[:63]),
		"Basic " + b64("c:"+k+" "), "Basic " + b64("c: "+k), "Basic " + b64("c:"+k[:63]+"\xc3\xa9"), "Basic " + b64(""),
		"Basic " + b64("c:"+k) + " x", "Basicx " + b64("c:"+k), " Basic " + b64("c:"+k), "Ba\u017fic " + b64("c:"+k),
		"Basic: " + b64("c:"+k), b64("c:" + k), "Basic " + b64("c:\x00"+k[1:]),
		// split at the last colon, this would be user "consumer:x" with a valid token
		"Basic " + b64("consumer:x:"+k)} {
		if _, _, f := Basic(one(v)); f == nil || *f != (Failure{401, "bad_token"}) {
			t.Errorf("%q: %+v", v, f)
		}
	}
	if _, _, f := Basic(nil); f == nil || *f != (Failure{401, "no_token"}) {
		t.Errorf("%+v", f)
	}
	v := "Basic " + b64("c:"+k)
	if _, _, f := Basic([]string{v, v}); f == nil || *f != (Failure{400, "dup_auth"}) {
		t.Errorf("%+v", f)
	}
}

func TestFormLongValueSpeed(t *testing.T) {
	long := strings.Repeat("A", 60000)
	started := time.Now()
	HeaderToken(one("Bearer "+long), "Bearer")
	Basic(one("Basic " + long))
	Basic(one("Basic " + strings.Repeat("=", 60000)))
	Basic(one("Basic " + b64(strings.Repeat(":", 40000))))
	QueryToken(strings.Repeat("apikey&", 5000), true, "apikey")
	QueryToken(strings.Repeat("&", 60000), true, "apikey")
	if el := time.Since(started); el > time.Second {
		t.Errorf("took %v", el)
	}
}

func TestInboundForm(t *testing.T) {
	headers := map[string][]string{}
	values := func(name string) []string { return headers[strings.ToLower(name)] }
	set := func(name, v string) { headers = map[string][]string{strings.ToLower(name): {v}} }
	for _, c := range []struct {
		in     Inbound
		header [2]string
		query  string
		user   string
	}{
		{Inbound{Form: FormHeader, Header: "X-Example-Key"}, [2]string{"X-Example-Key", k}, "", ""},
		{Inbound{Form: FormHeader, Header: "Authorization", Scheme: "Bearer"}, [2]string{"Authorization", "Bearer " + k}, "", ""},
		{Inbound{Form: FormSchemeParams, Header: "Authorization", Scheme: "Example", Param: "Token"},
			[2]string{"Authorization", `Example Token="` + k + `"`}, "", ""},
		{Inbound{Form: FormBasic, Header: "Authorization", Scheme: "Basic"}, [2]string{"Authorization", "Basic " + b64("u:"+k)}, "", "u"},
		{Inbound{Form: FormQuery, Param: "accesskey"}, [2]string{"X-Other", "x"}, "accesskey=" + k, ""},
	} {
		set(c.header[0], c.header[1])
		p, f := c.in.Extract(values, c.query, c.query != "")
		if f != nil || p.Token != k || p.User != c.user || p.HasUser != (c.in.Form == FormBasic) || p.HasQuery || p.Query != "" {
			t.Errorf("%+v: %+v %+v", c.in, p, f)
		}
		// the query is left as it came for every form but the query form
		p, _ = c.in.Extract(values, c.query+"&x=1", true)
		if want := strings.TrimPrefix(c.query+"&x=1", "accesskey="+k+"&"); p.Query != want {
			t.Errorf("%+v: query %q, want %q", c.in, p.Query, want)
		}
	}
}

func FuzzHeaderToken(f *testing.F) {
	for _, s := range []string{"Bearer " + k, "bearer " + k, "Bearer  " + k, "Bearer", "", k, "Basic " + k} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		got, fail := HeaderToken(one(v), "Bearer")
		if fail != nil {
			if *fail != (Failure{401, "bad_token"}) {
				t.Fatalf("%+v", fail)
			}
		} else if !ValidToken(got) || len(v) != 7+64 || !httphead.EqualFold(v[:7], "Bearer ") || v[7:] != got {
			t.Fatalf("token %q from %q", got, v)
		}
		got, fail = HeaderToken(one(v), "")
		if fail == nil && got != v {
			t.Fatalf("bare token %q from %q", got, v)
		}
	})
}

func FuzzBasic(f *testing.F) {
	for _, s := range []string{"Basic " + b64("c:"+k), "basic " + b64(":"+k), "Basic " + b64("c:x:"+k), "Basic YQ==", "Basic YR==",
		"Basic " + b64("c:" + k)[:20], "Basic"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		user, token, fail := Basic(one(v))
		if fail != nil {
			if *fail != (Failure{401, "bad_token"}) {
				t.Fatalf("%+v", fail)
			}
			return
		}
		if !ValidToken(token) || strings.Contains(user, ":") || len(v) < 6 || !httphead.EqualFold(v[:6], "Basic ") ||
			v[6:] != base64.StdEncoding.EncodeToString([]byte(user+":"+token)) {
			t.Fatalf("%q %q from %q", user, token, v)
		}
	})
}

func FuzzQueryToken(f *testing.F) {
	for _, s := range []string{"apikey=" + k, "x=1&APIKEY=" + k + "&y", "apikey=" + k + "&apikey=" + k, "&&apikey=" + k + "&", "apikey", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, q string) {
		token, rest, has, fail := QueryToken(q, true, "apikey")
		if fail != nil {
			return
		}
		if !ValidToken(token) {
			t.Fatalf("token %q from %q", token, q)
		}
		var kept []string
		removed := 0
		for _, part := range strings.Split(q, "&") {
			name, _, _ := strings.Cut(part, "=")
			if httphead.EqualFold(name, "apikey") {
				removed++
				continue
			}
			kept = append(kept, part)
		}
		if removed != 1 || rest != strings.Join(kept, "&") || has != (len(kept) > 0) {
			t.Fatalf("%q left %q %v", q, rest, has)
		}
		for _, part := range strings.Split(rest, "&") {
			if name, _, _ := strings.Cut(part, "="); has && httphead.EqualFold(name, "apikey") {
				t.Fatalf("%q left the parameter in %q", q, rest)
			}
		}
	})
}

func TestReservedHeaders(t *testing.T) {
	for _, h := range []string{"Host", "host", "HOST", "Connection", "Content-Length", "content-length", "Transfer-Encoding", "Keep-Alive",
		"Upgrade", "TE", "te", "Trailer", "Proxy-Authorization", "proxy-authorization", "Proxy-Connection", "Proxy-X", "Proxy-",
		"Accept-Encoding", "ACCEPT-ENCODING", "Accept", "Content-Type"} {
		if !ReservedHeader(h) {
			t.Errorf("%s allowed", h)
		}
	}
	for _, h := range []string{"Authorization", "X-Example-Key", "Cookie", "Proxy", "Proxyx-A", "X-Proxy-Authorization", "Hosts", "T",
		"Trailers", "Accept-Language", "Content-Lengths", "X-Host", "Upgrade-Insecure-Requests", "ApiKey"} {
		if ReservedHeader(h) {
			t.Errorf("%s refused", h)
		}
	}
}

func TestQueryValueEscaping(t *testing.T) {
	for in, want := range map[string]string{"AZaz09-._~": "AZaz09-._~", "a b": "a%20b", "a&b=c#d": "a%26b%3Dc%23d", "+/%": "%2B%2F%25",
		"\x00\xff": "%00%FF", "": "", "key_x": "key_x", "a.b.c": "a.b.c", "?": "%3F"} {
		if got := QueryValue(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
