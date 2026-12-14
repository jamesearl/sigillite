package gateway_test

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"

	"github.com/jamesearl/sigillite/gatewaytest"
)

// the header form at its edges: optional whitespace before a value is no part of it (RFC 9110 5.5), a token one
// character short or long is off grammar, whitespace before the colon is a malformed line (RFC 9112 5.1), and a
// value that outgrows the head budget is refused before any credential check
func TestFormHeaderStrict(t *testing.T) {
	for _, scheme := range []string{"", "Bearer"} {
		inbound := map[string]any{"form": "header", "header": "X-Example-Key"}
		prefix := ""
		if scheme != "" {
			inbound = map[string]any{"form": "header", "header": "Authorization", "scheme": scheme}
			prefix = scheme + " "
		}
		name := inbound["header"].(string)
		f := startForms(t, formProfile(inbound, bearerOut), defaultGrants(), upstreamKey, "", nil)
		good := name + ": " + prefix + consumerKey
		for _, c := range []struct {
			lines  []string
			status int
			reason any
		}{
			{[]string{good}, 200, nil},
			{[]string{strings.ToLower(name) + ": " + strings.ToUpper(prefix) + consumerKey}, 200, nil},
			{[]string{name + ":  " + prefix + consumerKey}, 200, nil},
			{[]string{name + ": \t" + prefix + consumerKey}, 200, nil},
			{[]string{name + ":  \t " + prefix + consumerKey}, 200, nil},
			{nil, 401, "no_token"},
			{[]string{name + "s: " + prefix + consumerKey}, 401, "no_token"},
			{[]string{good, strings.ToLower(name) + ": x"}, 400, "dup_auth"},
			{[]string{name + ": " + prefix + wrongKey}, 401, "unknown_token"},
			{[]string{good + " "}, 401, "bad_token"},
			{[]string{name + ": " + prefix + consumerKey[:63]}, 401, "bad_token"},
			{[]string{good + "0"}, 401, "bad_token"},
			{[]string{good + "\x7f"}, 400, "syntax"},
			{[]string{name + ": " + prefix}, 401, "bad_token"},
			{[]string{name + ":"}, 401, "bad_token"},
			{[]string{name + " : " + prefix + consumerKey}, 400, "syntax"},
			{[]string{name + "\t: " + prefix + consumerKey}, 400, "syntax"},
			{[]string{good + strings.Repeat(" ", 8192)}, 431, "headers_too_large"},
		} {
			key := any(nil)
			if c.status == 200 {
				key = "consumer/upstream#1"
			}
			r := gatewaytest.Send(t, f.port, []byte("GET /Sessions HTTP/1.1\r\nHost: "+hostHeader+"\r\n"+strings.Join(append(c.lines, "", ""), "\r\n")))
			if last := f.s.LastLog(); r.Status != c.status || last["reason"] != c.reason || last["key"] != key {
				t.Errorf("%.100q: %d %v, want %d %v", c.lines, r.Status, last, c.status, c.reason)
			}
		}
		want := f.head("/Sessions", "Authorization: Bearer "+upstreamKey)
		f.forwarded(want, want, want, want, want)
		f.logOmits(consumerKey, wrongKey, upstreamKey, gatewaytest.Digest(consumerKey))
	}
}

// the basic form at its edges; every username a config can hold is printable ASCII, so the user a request
// presents is compared byte for byte: no case folding, no unicode normalization, NUL is a byte like any other
func TestFormBasicStrict(t *testing.T) {
	keys := map[string]string{"u": gatewaytest.FakeKey("sigillite basic one"), "uv": gatewaytest.FakeKey("sigillite basic two"),
		"consumer-usr": consumerKey}
	var grants []gatewaytest.Grant
	for i, user := range []string{"u", "uv", "consumer-usr"} {
		grants = append(grants, gatewaytest.Grant{Consumer: []string{"one", "two", "consumer"}[i], Key: keys[user], Username: user,
			Routes: []string{"sessions"}})
	}
	f := startForms(t, formProfile(map[string]any{"form": "basic"}, bearerOut), grants, upstreamKey, "", nil)
	for user, key := range keys {
		f.expect(f.send("/Sessions", [2]string{"Authorization", basicValue(user, key)}), 200, nil)
	}
	want := f.head("/Sessions", "Authorization: Bearer "+upstreamKey)
	f.forwarded(want, want, want)
	good := [2]string{"Authorization", basicValue("consumer-usr", consumerKey)}
	for _, c := range []struct {
		headers  [][2]string
		status   int
		reason   string
		consumer any
	}{
		{nil, 401, "no_token", nil},
		{[][2]string{good, {"authorization", "Bearer x"}}, 400, "dup_auth", nil},
		{[][2]string{{"Authorization", "Basic " + base64.RawStdEncoding.EncodeToString([]byte("uv:"+keys["uv"]))}}, 401, "bad_token", nil},
		{[][2]string{{"Authorization", basicValue("consumer-usr", wrongKey)}}, 401, "unknown_token", nil},
		{[][2]string{{"Authorization", basicValue("consumer-usr\x00", consumerKey)}}, 401, "bad_username", "consumer"},
		{[][2]string{{"Authorization", basicValue("CONSUMER-USR", consumerKey)}}, 401, "bad_username", "consumer"},
		// fullwidth u (NFKC u), a combining acute after r (NFD of r-acute), the long s (folds to s)
		{[][2]string{{"Authorization", basicValue("consumer-\uff55sr", consumerKey)}}, 401, "bad_username", "consumer"},
		{[][2]string{{"Authorization", basicValue("consumer-usr\u0301", consumerKey)}}, 401, "bad_username", "consumer"},
		{[][2]string{{"Authorization", basicValue("consumer-u\u017fr", consumerKey)}}, 401, "bad_username", "consumer"},
		{[][2]string{{"Authorization", basicValue("u", keys["uv"])}}, 401, "bad_username", "two"},
		{[][2]string{{"Authorization", basicValue(strings.Repeat("u", 5000), keys["u"])}}, 401, "bad_username", "one"},
		{[][2]string{{"Authorization", basicValue(strings.Repeat("u", 6500), keys["u"])}}, 431, "headers_too_large", nil},
	} {
		r := f.send("/Sessions", c.headers...)
		if last := f.s.LastLog(); r.Status != c.status || last["reason"] != c.reason || last["consumer"] != c.consumer {
			t.Errorf("%.80q: %d %v, want %d %s", c.headers, r.Status, last, c.status, c.reason)
		}
	}
	f.forwarded()
	for _, k := range keys {
		f.logOmits(k)
	}
	f.logOmits(wrongKey, good[1][len("Basic "):])
	if text := f.s.Out.String(); strings.Contains(text, "consumer-usr") || strings.Contains(text, "uuuuuuuu") {
		t.Errorf("a username in the log: %s", text)
	}
}

// a request carrying two credential forms: a form the profile refuses is 400 before any key is looked at; the
// profile's own form is the only credential read; another credential header is ignored and never forwarded;
// another credential parameter is an undeclared query, 403 after the key matched
func TestTwoCredentialForms(t *testing.T) {
	grants := []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: []string{"sessions"}},
		{Consumer: "other", Key: otherKey, Routes: []string{"sessions"}}}
	f := startForms(t, formProfile(map[string]any{"form": "header", "header": "X-Example-Key"}, bearerOut), grants, upstreamKey, "", nil)
	key := [2]string{"X-Example-Key", consumerKey}
	for _, c := range []struct {
		target    string
		headers   [][2]string
		status    int
		reason    any
		consumer  any
		queryKeys []any
	}{
		{"/Sessions?token=" + otherKey, [][2]string{key}, 403, "query", "consumer", []any{"token"}},
		{"/Sessions?AccessKey=" + otherKey, [][2]string{key}, 400, "credential_form:AccessKey", nil, []any{"AccessKey"}},
		{"/Sessions", [][2]string{key, {"X-Example-Token", otherKey}}, 400, "credential_form:X-Example-Token", nil, []any{}},
		{"/Sessions", [][2]string{key, {"Authorization", sdkHeader(otherKey)}}, 200, nil, "consumer", []any{}},
		{"/Sessions", [][2]string{{"X-Example-Key", wrongKey}, {"Authorization", sdkHeader(consumerKey)}}, 401, "unknown_token", nil, []any{}},
		{"/Sessions", [][2]string{{"Authorization", sdkHeader(consumerKey)}}, 401, "no_token", nil, []any{}},
	} {
		last := f.expect(f.send(c.target, c.headers...), c.status, c.reason)
		if last["consumer"] != c.consumer || !reflect.DeepEqual(last["query_keys"], c.queryKeys) {
			t.Errorf("%s %v: %v", c.target, c.headers, last)
		}
	}
	f.forwarded(f.head("/Sessions", "Authorization: Bearer "+upstreamKey))
	f.logOmits(consumerKey, otherKey, wrongKey, upstreamKey)
}
