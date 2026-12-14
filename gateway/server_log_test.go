package gateway_test

import (
	"fmt"
	"net"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
)

var logFields = []string{"ts", "upstream", "consumer", "key", "method", "path", "query_keys", "decision", "reason", "status",
	"upstream_status", "upstream_key", "upstream_retry", "bytes", "ms"}

var tsRE = regexp.MustCompile(`\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z\z`)

func assertFields(t *testing.T, rec map[string]any) {
	t.Helper()
	if len(rec) != len(logFields) {
		t.Errorf("fields %v", rec)
	}
	for _, f := range logFields {
		if _, ok := rec[f]; !ok {
			t.Errorf("missing %s in %v", f, rec)
		}
	}
}

func TestLogRequestFields(t *testing.T) {
	h := start(t, setup{})
	h.get("/Sessions?x=1&y")
	h.get("/Sessions")
	logs := h.logs()
	if len(logs) != 2 {
		t.Fatalf("%v", logs)
	}
	for _, l := range logs {
		assertFields(t, l)
	}
	first, second := logs[0], logs[1]
	if first["consumer"] != "consumer" || first["method"] != "GET" || first["path"] != "/Sessions" ||
		!reflect.DeepEqual(first["query_keys"], []any{"x", "y"}) || first["decision"] != "deny" || jsonNumber(first["status"]) != 403 ||
		first["upstream_status"] != nil {
		t.Errorf("%v", first)
	}
	if second["decision"] != "allow" || jsonNumber(second["status"]) != 200 || jsonNumber(second["upstream_status"]) != 200 ||
		jsonNumber(second["bytes"]) != 2 || !reflect.DeepEqual(second["query_keys"], []any{}) || second["key"] != "consumer/upstream#1" ||
		second["upstream_key"] != "current" {
		t.Errorf("%v", second)
	}
	if _, ok := second["ms"].(float64); !ok || !tsRE.MatchString(second["ts"].(string)) {
		t.Errorf("%v", second)
	}
	if !strings.Contains(h.s.Out.String(), `"ms":`) || !regexp.MustCompile(`"ms":[0-9]+\.[0-9]\}`).MatchString(h.s.Out.String()) {
		t.Errorf("ms format %s", h.s.Out.String())
	}
	h.send([]byte("GET //Sessions?AccessKey=x HTTP/1.1\r\nHost: " + hostHeader + "\r\n\r\n"))
	unparsed := h.last()
	assertFields(t, unparsed)
	if unparsed["path"] != "//Sessions" || unparsed["query_keys"] != nil || unparsed["consumer"] != nil {
		t.Errorf("%v", unparsed)
	}
}

func TestLogReasonCodes(t *testing.T) {
	h := start(t, setup{})
	auth := [2]string{"Authorization", sdkHeader(consumerKey)}
	host := [2]string{"Host", hostHeader}
	cases := []struct {
		raw      []byte
		status   int
		reason   string
		consumer any
	}{
		{[]byte("GET //Sessions HTTP/1.1\r\n\r\n"), 400, "syntax", nil},
		{gatewaytest.Request("/Sessions", "GET", "HTTP/1.1", [][2]string{host, auth, {"Content-Length", "1"}}, []byte("x")), 400, "body", nil},
		{gatewaytest.Request("/Sessions", "GET", "HTTP/1.1", [][2]string{host, auth, auth}, nil), 400, "dup_auth", nil},
		{gatewaytest.Request("/Sessions", "GET", "HTTP/1.1", [][2]string{host, auth, {"X-Example-Token", "x"}}, nil), 400,
			"credential_form:X-Example-Token", nil},
		{gatewaytest.Request("/Sessions?AccessKey=x", "GET", "HTTP/1.1", [][2]string{host, auth}, nil), 400, "credential_form:AccessKey", nil},
		{gatewaytest.Request("/Sessions", "GET", "HTTP/1.1", [][2]string{host, auth, {"X-Pad", strings.Repeat("a", 9000)}}, nil), 431,
			"headers_too_large", nil},
		{gatewaytest.Request("/Sessions", "GET", "HTTP/1.1", [][2]string{host}, nil), 401, "no_token", nil},
		{gatewaytest.Request("/Sessions", "GET", "HTTP/1.1", [][2]string{host, {"Authorization", "Bearer " + consumerKey}}, nil), 401, "bad_token", nil},
		{gatewaytest.Request("/Sessions", "GET", "HTTP/1.1", [][2]string{host, {"Authorization", ex(`Token="` + wrongKey + `"`)}}, nil), 401,
			"unknown_token", nil},
		{gatewaytest.Request("/Sessions", "DELETE", "HTTP/1.1", [][2]string{host, auth}, nil), 403, "method", "consumer"},
		{gatewaytest.Request("/Auth/Keys", "GET", "HTTP/1.1", [][2]string{host, auth}, nil), 403, "deny:GET /Auth/**", "consumer"},
		{gatewaytest.Request("/Items", "GET", "HTTP/1.1", [][2]string{host, auth}, nil), 403, "no_rule", "consumer"},
		{gatewaytest.Request("/Sessions?x", "GET", "HTTP/1.1", [][2]string{host, auth}, nil), 403, "query", "consumer"},
		{gatewaytest.Request("/Sessions", "TRACE", "HTTP/1.1", [][2]string{host, auth}, nil), 501, "method", nil},
		{gatewaytest.Request("/Sessions", "GET", "HTTP/1.1", [][2]string{auth}, nil), 400, "host", nil},
		{gatewaytest.Request("/Sessions", "GET", "HTTP/1.1", [][2]string{host, auth, {"Expect", "x"}}, nil), 417, "expect", nil},
	}
	for _, c := range cases {
		h.assertStatus(h.send(c.raw), c.status, c.reason)
		rec := h.last()
		assertFields(t, rec)
		var key any
		if c.consumer != nil {
			key = "consumer/upstream#1"
		}
		if rec["consumer"] != c.consumer || rec["key"] != key || rec["upstream_key"] != nil || rec["decision"] != "deny" {
			t.Errorf("%s: %v", c.reason, rec)
		}
	}
	h.clock.set(expires)
	h.assertStatus(h.get("/Sessions"), 401, "expired")
	if h.last()["consumer"] != "consumer" || h.last()["decision"] != "deny" {
		t.Errorf("%v", h.last())
	}
	h.clock.set(time.Time{})
	for _, c := range []struct {
		reply  []byte
		reason string
	}{{gatewaytest.HTTPReply(500, nil), "upstream_status"}, {gatewaytest.HTTPReply(401, nil), "upstream_auth"}, {[]byte("x"), "upstream_error"}} {
		h.up.SetReply(c.reply)
		h.assertStatus(h.get("/Sessions"), 502, c.reason)
		rec := h.last()
		assertFields(t, rec)
		if rec["decision"] != "error" || rec["consumer"] != "consumer" || rec["key"] != "consumer/upstream#1" || rec["upstream_key"] != "current" {
			t.Errorf("%s: %v", c.reason, rec)
		}
	}
}

func windows(key string) []string {
	var out []string
	for i := 0; i+8 <= len(key); i++ {
		out = append(out, key[i:i+8])
	}
	return out
}

func pieces(secret, text string) []string {
	var out []string
	for _, w := range windows(secret) {
		if strings.Contains(text, w) {
			out = append(out, w)
		}
	}
	return out
}

// every place a client can put key-shaped bytes that reach a log field: query names, path segments, request
// lines that did not parse, split by whitespace, and runs of 32 or more taken from inside a key; each key and
// digest is checked whole and by every 8 bytes in a row, and the 8-byte check must find a piece of a key's
// middle.
func TestLogHidesSecrets(t *testing.T) {
	h := start(t, setup{})
	keys := []string{consumerKey, upstreamKey, wrongKey}
	auth := [2]string{"Authorization", sdkHeader(consumerKey)}
	host := [2]string{"Host", hostHeader}
	req := func(target string, hs ...[2]string) []byte {
		return gatewaytest.Request(target, "GET", "HTTP/1.1", append([][2]string{host}, hs...), nil)
	}
	raws := [][]byte{req("/Sessions", auth), req("/Sessions", [2]string{"X-Example-Token", upstreamKey}),
		req("/Sessions", [2]string{"Authorization", ex(`Token="` + upstreamKey + `"`)}),
		req("/Sessions", [2]string{"Authorization", ex(`Token="` + wrongKey + `"`)}), req("/Sessions", auth, [2]string{"Cookie", consumerKey})}
	for _, k := range keys {
		for _, withAuth := range []bool{true, false} {
			var hs [][2]string
			if withAuth {
				hs = [][2]string{auth}
			}
			for _, target := range []string{"/Sessions?AccessKey=" + k, "/Sessions?x=" + k, "/Sessions?" + k, "/Sessions?" + k + "&x=1",
				"/Sessions?x=1&" + k + "=2", "/Sessions/" + k, "/Sessions/" + k + "/Viewing", "/" + k, "/Items/" + k + "/Images",
				"/a_" + k, "/" + k + "-x", "/Sessions?a_" + k} {
				raws = append(raws, req(target, hs...))
			}
			// fragments under 32 bytes are caught only for the upstream key, whose windows the scrubber holds;
			// a consumer key is known to the gateway only by its digest, so the 32-run rule is its cover
			if k == upstreamKey {
				for _, target := range []string{"/x/" + k[3:11], "/x/" + k[len(k)-9:], "/Sessions?" + k[2:12],
					"/" + k[:20] + "_" + k[20:], "/Sessions/" + k[5:13] + "?" + k[13:21] + "=1"} {
					raws = append(raws, req(target, hs...))
				}
			}
			if len(k) == 64 {
				for _, target := range []string{"/Sessions/" + k[1:], "/Sessions/" + k[:32] + "-" + k[32:], "/" + k[16:48],
					"/x_" + k[7:39], "/Sessions?" + k[1:33]} {
					raws = append(raws, req(target, hs...))
				}
			}
		}
		for _, raw := range []string{"?AccessKey=" + k + " /Sessions HTTP/1.1\r\n\r\n", "GET\t/?AccessKey=" + k + " HTTP/1.1\r\n\r\n",
			"GET\t/Sessions?" + k + " HTTP/1.1\r\n\r\n", "GET /Sessions?AccessKey=" + k + "#x HTTP/1.1\r\n\r\n",
			"GET /Sessions#" + k + " HTTP/1.1\r\n\r\n", "GET //Sessions?" + k + " HTTP/1.1\r\n\r\n", k + " /Sessions HTTP/1.1\r\n\r\n",
			"GET " + k + " HTTP/1.1\r\n\r\n", "GET /" + k + "\x01 HTTP/1.1\r\n\r\n", "GET /x\t" + k + " HTTP/1.1\r\n\r\n",
			"GET /x\x0b" + k + " HTTP/1.1\r\n\r\n", "GET /x\x85" + k + " HTTP/1.1\r\n\r\n", "GET /x " + k + " HTTP/1.1\r\n\r\n",
			"GET /Sessions HTTP/1.1 " + k + "\r\n\r\n", " " + k + "\r\n\r\n", k + "\r\n\r\n", "GET /" + k + "/" + k + "\r\n\r\n",
		} {
			raws = append(raws, []byte(raw))
		}
		if k == upstreamKey {
			raws = append(raws, []byte("GET /x/"+k[20:]+"/"+k[:20]+" HTTP/1.1\r\nHost: a\r\n\r\n"))
		}
	}
	// a fresh gateway for each LogBurst requests, so no line is held back by the keyless line budget
	var text string
	for len(raws) > 0 {
		batch := raws[:min(gateway.LogBurst, len(raws))]
		raws = raws[len(batch):]
		for _, raw := range batch {
			h.send(raw)
		}
		h.s.WaitLogs(len(batch), gatewaytest.Step)
		if n := len(h.logs()); n < len(batch) {
			t.Fatalf("%d lines for %d requests", n, len(batch))
		}
		text += h.s.Out.String()
		if len(raws) > 0 {
			h = start(t, setup{})
		}
	}
	if len(pieces(consumerKey, "x"+consumerKey[28:36]+"x")) != 1 || len(pieces(consumerKey, "x"+consumerKey[28:35]+"x")) != 0 {
		t.Fatal("the 8-byte check misses a piece of a key")
	}
	for _, secret := range append(keys, gatewaytest.Digest(consumerKey), gatewaytest.Digest(wrongKey)) {
		if strings.Contains(text, secret) || len(pieces(secret, text)) != 0 {
			t.Errorf("%s...: %v", secret[:4], pieces(secret, text))
		}
	}
	if !strings.Contains(text, `"consumer":"consumer"`) {
		t.Error("the consumer's line is missing")
	}
}

func TestLogRedactTarget(t *testing.T) {
	h := start(t, setup{})
	for _, c := range []struct {
		target, path string
		names        []any
	}{
		{"/x/" + strings.Repeat("A1", 16) + "/y", "/x/<redacted>/y", []any{}}, {"/x/" + upstreamKey[4:12], "/x/<redacted>", []any{}},
		{"/Sessions?a_b=v&ok", "/Sessions", []any{"a_b", "ok"}}, {"/Sessions?a-b=v&ok", "/Sessions", []any{"<redacted>", "ok"}},
		{"/Sessions?" + upstreamKey[2:12] + "=v&ok", "/Sessions", []any{"<redacted>", "ok"}},
	} {
		h.get(c.target)
		if last := h.last(); last["path"] != c.path || !reflect.DeepEqual(last["query_keys"], c.names) {
			t.Errorf("%s: %v", c.target, last)
		}
	}
}

// a method is logged only as [A-Z]{1,16}, which can still hold 8 bytes of an upstream key: they are redacted
// whether the line parsed or not
func TestLogRedactMethod(t *testing.T) {
	const key = "UPPERCASEWINDOWThrowawayKey01234"
	up := gatewaytest.NewUpstream(t)
	inst := gatewaytest.Build(t, gatewaytest.Spec{Profile: []byte(profileJSON), UpstreamKey: key, UpstreamPort: up.Port(),
		Grants: defaultGrants()})
	s := gatewaytest.Start(t, inst, gateway.Options{ClientTimeout: time.Second})
	for _, c := range []struct {
		line   string
		status int
	}{{"UPPERCAS /Sessions HTTP/1.1", 501}, {"XPCASEWINDOWX /Sessions HTTP/1.1", 501}, {"UPPERCASEWINDOWS //x HTTP/1.1", 400},
		{"CASEWIND //x?y HTTP/1.1", 400}} {
		r := gatewaytest.Send(t, s.Port("upstream"), []byte(c.line+"\r\nHost: "+hostHeader+"\r\nAuthorization: "+sdkHeader(consumerKey)+"\r\n\r\n"))
		if r.Status != c.status {
			t.Errorf("%s: %d", c.line, r.Status)
		}
		if got := s.LastLog()["method"]; got == nil || !strings.Contains(got.(string), "<redacted>") {
			t.Errorf("%s: method %v", c.line, got)
		}
	}
	if p := pieces(key, s.Out.String()); len(p) != 0 {
		t.Errorf("%v", p)
	}
	r := gatewaytest.Send(t, s.Port("upstream"), []byte("UPPERCA /Sessions HTTP/1.1\r\nHost: "+hostHeader+"\r\n\r\n"))
	if r.Status != 501 || s.LastLog()["method"] != "UPPERCA" {
		t.Errorf("7 bytes of the key: %d %v", r.Status, s.LastLog()["method"])
	}
}

func TestLogUnparsedLine(t *testing.T) {
	h := start(t, setup{})
	for i, c := range []struct {
		line   string
		method any
		path   string
	}{
		{"GET //x?a HTTP/1.1", "GET", "//x"}, {"get //x HTTP/1.1", nil, "//x"}, {"GET", "GET", ""},
		{"GET //" + strings.Repeat("a", 40) + "\x01 HTTP/1.1", "GET", `//<redacted>\x01`},
		{"GET /Sessions\x1b[2J\x07\x00\x7f\x80\\\"}{\"x\":1 HTTP/1.1", "GET", `/Sessions\x1b[2J\x07\x00\x7f\x80\x5c"}{"x":1`},
		{"GET /" + strings.Repeat("a-", 1000) + "\x01 HTTP/1.1", "GET", ("/" + strings.Repeat("a-", 1000))[:256]},
	} {
		h.assertStatus(h.send([]byte(c.line+"\r\n\r\n")), 400, "syntax")
		if n := len(h.logs()); n != i+1 {
			t.Fatalf("%q: %d lines, want %d", c.line, n, i+1)
		}
		if last := h.last(); last["method"] != c.method || last["path"] != c.path {
			t.Errorf("%q: %v", c.line, last)
		}
	}
}

type secretError struct{ text string }

func (e secretError) Error() string { return e.text }

func TestLogHandlerFault(t *testing.T) {
	broken := func() time.Time { panic(secretError{consumerKey}) }
	h := start(t, setup{clock: broken})
	if r := h.get("/Sessions"); r.Status != 0 {
		t.Errorf("%d", r.Status)
	}
	logs := h.s.WaitLogs(1, gatewaytest.Step)
	if len(logs) != 1 {
		t.Fatalf("%v", logs)
	}
	want := map[string]any{"event": "handler_error", "error": "gateway_test.secretError", "peer": "127.0.0.1", "upstream": "upstream"}
	for k, v := range want {
		if logs[0][k] != v {
			t.Errorf("%s: %v", k, logs[0][k])
		}
	}
	if len(logs[0]) != 5 || strings.Contains(h.s.Out.String(), consumerKey) {
		t.Errorf("%v", logs[0])
	}
}

func TestLogStartLineExpired(t *testing.T) {
	for _, c := range []struct {
		now     time.Time
		expired string
	}{{expires.Add(-time.Microsecond), "[]"}, {expires, "[alpha beta]"}} {
		h := start(t, setup{grants: []gatewaytest.Grant{{Consumer: "alpha", Key: consumerKey, Routes: []string{"sessions"}},
			{Consumer: "beta", Key: otherKey, Routes: []string{"ping"}}}})
		h.clock.set(c.now)
		h.s.G.LogStart(map[string]net.Listener{"upstream": h.s.Listener("upstream")})
		rec := h.last()
		if rec["event"] != "start" || fmt.Sprint(rec["consumers"]) != "[alpha beta]" || fmt.Sprint(rec["expired"]) != c.expired ||
			jsonNumber(rec["deny_rules"]) != 9 || jsonNumber(rec["granted_routes"]) != 2 || rec["profile"] != "example-1" ||
			jsonNumber(rec["max_connections"]) != 16 || !tsRE.MatchString(rec["ts"].(string)) {
			t.Errorf("%v: %v", c.now, rec)
		}
		for _, secret := range []string{upstreamKey, consumerKey, gatewaytest.Digest(consumerKey)} {
			if strings.Contains(h.s.Out.String(), secret) {
				t.Errorf("secret in the start line")
			}
		}
	}
}

// ids of 24 characters keep every label under the 32-character redaction
func TestLogLongestLabel(t *testing.T) {
	up := gatewaytest.NewUpstream(t)
	id, consumer := strings.Repeat("u", 24), strings.Repeat("c", 24)
	inst := gatewaytest.BuildMulti(t, gatewaytest.MultiSpec{Profiles: map[string][]byte{"p": []byte(profileJSON)},
		Upstreams: []gatewaytest.UpstreamSpec{{ID: id, Profile: "p", Key: upstreamKey, Port: up.Port(),
			Grants: []gatewaytest.Grant{{Consumer: consumer, Routes: []string{"sessions"}, Keys: []gatewaytest.Key{{N: 9999, Key: consumerKey}}}}}}})
	s := gatewaytest.Start(t, inst, gateway.Options{ClientTimeout: time.Second})
	gatewaytest.Send(t, s.Port(id), request("/Sessions", nil, consumerKey, "GET", "HTTP/1.1", nil))
	if last := s.LastLog(); last["key"] != consumer+"/"+id+"#9999" || last["consumer"] != consumer || last["upstream"] != id {
		t.Errorf("%v", last)
	}
}
