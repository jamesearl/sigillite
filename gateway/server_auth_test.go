package gateway_test

import (
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gatewaytest"
)

func TestClientShapes(t *testing.T) {
	h := start(t, setup{})
	headers := [][2]string{{"Authorization", sdkHeader(consumerKey)}, {"Authorization", ex(`Token="` + consumerKey + `"`)},
		{"Authorization", `example Token="` + consumerKey + `"`}, {"authorization", sdkHeader(consumerKey)},
		{"AUTHORIZATION", sdkHeader(consumerKey)}}
	for _, header := range headers {
		h.assertStatus(h.getAs("", "GET", "/Sessions", header), 200, "")
		if h.last()["consumer"] != "consumer" {
			t.Errorf("%q: %v", header, h.last())
		}
	}
	reqs := h.up.Requests()
	if len(reqs) != len(headers) {
		t.Errorf("%d", len(reqs))
	}
	for _, raw := range reqs {
		if strings.Contains(string(raw), consumerKey) || strings.Contains(string(raw), gatewaytest.Digest(consumerKey)) ||
			!strings.Contains(string(raw), `Token="`+upstreamKey+`"`) {
			t.Errorf("%q", raw)
		}
	}
}

func TestUnauthorized(t *testing.T) {
	h := start(t, setup{})
	k := consumerKey
	cases := []struct{ value, reason string }{
		{"", "no_token"}, {"Bearer " + k, "bad_token"}, {ex(`Token="` + upstreamKey + `"`), "bad_token"},
		{ex(`Token="` + k + `" `), "bad_token"}, {ex(`Token="` + wrongKey + `"`), "unknown_token"},
		{ex(`Token="` + gatewaytest.Digest(consumerKey) + `"`), "unknown_token"},
	}
	for _, c := range cases {
		var headers [][2]string
		if c.value != "" {
			headers = [][2]string{{"Authorization", c.value}}
		}
		r := h.send(request("/Sessions", headers, "", "GET", "HTTP/1.1", nil))
		h.assertStatus(r, 401, c.reason)
		h.assertErrorBody(r, "unauthorized")
	}
	h.assertNothingForwarded()
}

func TestExpiry(t *testing.T) {
	h := start(t, setup{})
	h.clock.set(expires.Add(-time.Microsecond))
	h.assertStatus(h.get("/Sessions"), 200, "")
	h.clock.set(expires)
	h.assertStatus(h.get("/Sessions"), 401, "expired")
	if h.last()["consumer"] != "consumer" {
		t.Errorf("%v", h.last())
	}
	h.assertStatus(h.getAs(wrongKey, "GET", "/Sessions"), 401, "unknown_token")
	if len(h.up.Requests()) != 1 {
		t.Errorf("%d", len(h.up.Requests()))
	}
}

func threeGrants() []gatewaytest.Grant {
	return []gatewaytest.Grant{{Consumer: "alpha", Key: consumerKey, Routes: []string{"sessions"}},
		{Consumer: "beta", Key: otherKey, Routes: []string{"ping"}}, {Consumer: "gamma", Key: wrongKey, Routes: []string{"sessions"}}}
}

func TestComparesPerRequest(t *testing.T) {
	spy := &compareSpy{}
	h := start(t, setup{grants: threeGrants(), compare: spy.compare})
	unknown := gatewaytest.FakeKey("sigillite throwaway unknown key")
	all := []string{gatewaytest.Digest(consumerKey), gatewaytest.Digest(otherKey), gatewaytest.Digest(wrongKey)}
	sort.Strings(all)
	for _, c := range []struct {
		key     string
		status  int
		expired bool
	}{{consumerKey, 200, false}, {otherKey, 403, false}, {wrongKey, 200, false}, {unknown, 401, false}, {consumerKey, 401, true}} {
		if c.expired {
			h.clock.set(expires)
		}
		h.assertStatus(h.getAs(c.key, "GET", "/Sessions"), c.status, "")
		calls := spy.take()
		if len(calls) != 3 {
			t.Errorf("%d compares", len(calls))
			continue
		}
		var stored []string
		for _, call := range calls {
			if call[0] != gatewaytest.Digest(c.key) {
				t.Errorf("compared %q", call[0])
			}
			stored = append(stored, call[1])
		}
		sort.Strings(stored)
		if strings.Join(stored, ",") != strings.Join(all, ",") {
			t.Errorf("stored digests %q", stored)
		}
	}
}

func TestNoCompareBeforeAuth(t *testing.T) {
	spy := &compareSpy{}
	h := start(t, setup{grants: threeGrants(), compare: spy.compare})
	h.assertStatus(h.getAs("", "GET", "/Sessions"), 401, "no_token")
	h.assertStatus(h.get("/Sessions?AccessKey=x"), 400, "credential_form:AccessKey")
	h.assertStatus(h.getAs("", "GET", "/Sessions", [2]string{"Authorization", "Bearer " + consumerKey}), 401, "bad_token")
	h.assertStatus(h.get("/Sessions", [2]string{"Authorization", sdkHeader(consumerKey)}), 400, "dup_auth")
	h.assertStatus(h.get("/Sessions", [2]string{"authorization", "x"}), 400, "dup_auth")
	h.assertStatus(h.getAs(consumerKey, "TRACE", "/Sessions"), 501, "method")
	h.assertStatus(h.get("/Sessions", [2]string{"Content-Length", "1"}), 400, "body")
	if calls := spy.take(); len(calls) != 0 {
		t.Errorf("%d compares", len(calls))
	}
}

func TestPathCaseForwarded(t *testing.T) {
	h := start(t, setup{grants: []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: []string{"ping", "similar"}}}})
	for _, target := range []string{"/SyStEm/pInG", "/items/AbC-1/SIMILAR"} {
		if r := h.get(target); r.Status != 200 {
			t.Errorf("%s: %d %v", target, r.Status, h.last())
		}
	}
	h.assertStatus(h.get("/items/AbC_1/Similar"), 403, "no_rule")
	got := strings.Join(requestLines(h.up.Requests()), "|")
	if want := "GET /System/Ping HTTP/1.1|GET /Items/AbC-1/Similar HTTP/1.1"; got != want {
		t.Errorf("%s", got)
	}
}

func TestMethods(t *testing.T) {
	h := start(t, setup{})
	for _, c := range []struct {
		method string
		status int
	}{{"POST", 403}, {"OPTIONS", 403}, {"TRACE", 501}, {"CONNECT", 501}} {
		h.assertStatus(h.getAs(consumerKey, c.method, "/Sessions"), c.status, "method")
	}
	h.assertNothingForwarded()
}

func TestHEADReply(t *testing.T) {
	h := start(t, setup{})
	r := h.getAs(consumerKey, "HEAD", "/Sessions")
	if r.Status != 403 || len(r.Body) != 0 {
		t.Fatalf("%+v", r)
	}
	if cl, _ := r.Header("Content-Length"); cl != "21" {
		t.Errorf("%q", cl)
	}
	if jsonNumber(h.last()["bytes"]) != 0 {
		t.Errorf("%v", h.last())
	}
	r = h.send([]byte("HEAD //x HTTP/1.1\r\nHost: " + hostHeader + "\r\n\r\n"))
	if r.Status != 400 || len(r.Body) != 0 {
		t.Errorf("head refusal of the request line: %+v", r)
	}
}

func TestDenyReasonLogged(t *testing.T) {
	h := start(t, setup{})
	for _, c := range [][2]string{{"/Auth/Keys?x=1", "deny:GET /Auth/**"}, {"/sessions/x/Viewing", "deny:GET /Sessions/*/**"},
		{"/Sessions/a_b", "deny:GET /Sessions/*/**"}, {"/AuthKeys", "no_rule"}, {"/Nope?x=1", "no_rule"}} {
		if r := h.get(c[0]); r.Status != 403 || h.last()["reason"] != c[1] {
			t.Errorf("%s: %d %v", c[0], r.Status, h.last())
		}
	}
	h.assertNothingForwarded()
}

func TestConsumerPaths(t *testing.T) {
	h := start(t, setup{grants: []gatewaytest.Grant{{Consumer: "alpha", Key: consumerKey, Routes: []string{"sessions"}},
		{Consumer: "beta", Key: otherKey, Routes: []string{"ping"}}}})
	h.assertStatus(h.getAs(consumerKey, "GET", "/System/Ping"), 403, "no_rule")
	if h.last()["consumer"] != "alpha" {
		t.Errorf("%v", h.last())
	}
	h.assertStatus(h.getAs(otherKey, "GET", "/Sessions"), 403, "no_rule")
	if h.last()["consumer"] != "beta" {
		t.Errorf("%v", h.last())
	}
	h.assertNothingForwarded()
	h.assertStatus(h.getAs(consumerKey, "GET", "/Sessions"), 200, "")
	h.assertStatus(h.getAs(otherKey, "GET", "/System/Ping"), 200, "")
	reqs := h.up.Requests()
	if !strings.Contains(string(reqs[len(reqs)-1]), `Device="beta", DeviceId="sigillite-beta"`) {
		t.Errorf("%q", reqs[len(reqs)-1])
	}
}

func TestBadTargets(t *testing.T) {
	h := start(t, setup{})
	for _, target := range []string{"", "//Sessions", "/Sessions/", "/System/../Sessions", "/%53essions", "/%2e%2e/Auth/Keys",
		"/Sessions;x=1", "http://upstream/Sessions", "*", "/Sessions#x", "/Ses sions", " /Sessions", "/Sessions\x00", "/Sessions\x01",
		"/Sessions\xe9", "/Sessions?%41ccessKey=x", "/Sessions?x\t", "/Sessions?x=\x7f", "/Sessions?x=\""} {
		r := h.get(target)
		if r.Status != 400 || h.last()["reason"] != "syntax" {
			t.Errorf("%q: %d %v", target, r.Status, h.last())
		}
		h.assertErrorBody(r, "bad_request")
	}
	h.assertNothingForwarded()
}

func TestBadLines(t *testing.T) {
	h := start(t, setup{})
	rest := "\r\nHost: " + hostHeader + "\r\nAuthorization: " + sdkHeader(consumerKey) + "\r\n\r\n"
	for _, head := range []string{"", " \t ", "\r\nGET /Sessions HTTP/1.1", " GET /Sessions HTTP/1.1", "get /Sessions HTTP/1.1",
		"GET  /Sessions HTTP/1.1", "GET /Sessions\n HTTP/1.1", "GET /Sessions HTTP/1.1 x", "GET /Sessions HTTP/2.0", "PRI * HTTP/2.0"} {
		r := h.send([]byte(head + rest))
		if r.Status != 400 || h.last()["reason"] != "syntax" {
			t.Errorf("%q: %d %v", head, r.Status, h.last())
		}
		h.assertErrorBody(r, "bad_request")
	}
	h.assertNothingForwarded()
}

// a probe that connects and closes gets no reply and one quiet_close line
func TestTCPProbe(t *testing.T) {
	h := start(t, setup{})
	for i := 0; i < 3; i++ {
		c := connect(t, h.port)
		c.CloseWrite()
		if raw := gatewaytest.ReadToEOF(c); len(raw) != 0 {
			t.Errorf("%q", raw)
		}
		c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	if logs := h.logs(); strings.Join(reasons(logs), ",") != "quiet_close,quiet_close,quiet_close" {
		t.Errorf("%v", logs)
	}
	h.assertNothingForwarded()
}

// a refused name anywhere in the query, empty parts and repeats around it included
func TestCredentialQueries(t *testing.T) {
	h := start(t, setup{})
	for _, c := range [][2]string{{"/Sessions?ACCESS_KEY=x", "access_key"}, {"/Auth/Keys?AccessKey=" + upstreamKey, "AccessKey"},
		{"/Nope?AccessKey=1", "AccessKey"}, {"/Sessions?x=1&accesskey", "AccessKey"}, {"/Sessions?&&AccessKey=1", "AccessKey"},
		{"/Sessions?AccessKey=1&AccessKey=2", "AccessKey"}, {"/Sessions?" + strings.Repeat("a=1&", 125) + "AccessKey", "AccessKey"}} {
		for _, key := range []string{consumerKey, ""} {
			if r := h.send(request(c[0], nil, key, "GET", "HTTP/1.1", nil)); r.Status != 400 || h.last()["reason"] != "credential_form:"+c[1] {
				t.Errorf("%s: %d %v", c[0], r.Status, h.last())
			}
		}
	}
	// a refused name as a value, or joined to another name, passes the credential check and meets the query rule
	for _, target := range []string{"/Sessions?=AccessKey", "/Sessions?x=AccessKey=1", "/Sessions?AccessKey;x=1", "/Sessions?Access+Key=1",
		"/Sessions?AccessKey.=1"} {
		if r := h.get(target); r.Status != 403 || h.last()["reason"] != "query" {
			t.Errorf("%s: %d %v", target, r.Status, h.last())
		}
	}
	h.assertNothingForwarded()
}
