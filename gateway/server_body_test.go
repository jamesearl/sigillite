package gateway_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
)

const (
	graphDoc  = "query {\n  counts {\n    widgets\n    gadgets\n  }\n}"
	pingDoc   = "{ ping }"
	graphBody = `{"query":"query {\n  counts {\n    widgets\n    gadgets\n  }\n}"}`
	pingBody  = `{"query":"{ ping }"}`
)

func graphProfile(edit func(routes map[string]any)) []byte {
	routes := map[string]any{
		"graph":  map[string]any{"method": "POST", "path": "/graph", "body": map[string]any{"graphql_documents": map[string]any{"documents": []any{graphDoc, pingDoc}}}},
		"small":  map[string]any{"method": "POST", "path": "/graph/small", "body": map[string]any{"graphql_documents": map[string]any{"documents": []any{pingDoc}}, "max_bytes": 64}},
		"status": map[string]any{"method": "GET", "path": "/status"},
	}
	if edit != nil {
		edit(routes)
	}
	b, err := json.Marshal(map[string]any{
		"name": "example-graph-1", "path_case": "sensitive", "key_pattern": "[A-Za-z0-9]{16,128}",
		"inbound": map[string]any{"form": "header", "header": "X-Example-Key"}, "refuse": map[string]any{"headers": []any{}, "query": []any{"key"}},
		"outbound": map[string]any{"form": "header", "header": "X-Example-Key", "template": "{key}"},
		"deny":     []any{"GET /graph", "GET /console/**"}, "routes": routes,
	})
	if err != nil {
		panic(err)
	}
	return b
}

func startGraph(t *testing.T, routes []string, previous string, edit func(map[string]any)) *forms {
	t.Helper()
	return startForms(t, graphProfile(edit), []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: routes}},
		upstreamKey, previous, nil)
}

var graphRoutes = []string{"graph", "small", "status"}

func post(target, ctype, body string, extra ...[2]string) []byte {
	hs := [][2]string{{"Host", hostHeader}, {"X-Example-Key", consumerKey}}
	if ctype != "" {
		hs = append(hs, [2]string{"Content-Type", ctype})
	}
	hs = append(hs, [2]string{"Content-Length", strconv.Itoa(len(body))})
	return gatewaytest.Request(target, "POST", "HTTP/1.1", append(hs, extra...), []byte(body))
}

func (f *forms) raw(data []byte) gatewaytest.Response {
	return gatewaytest.Send(f.t, f.port, data)
}

func (f *forms) forwardedPost(path, key, body string) string {
	return "POST " + path + " HTTP/1.1\r\n" + fmt.Sprintf("Host: 127.0.0.1:%d\r\n", f.up.Port()) + "X-Example-Key: " + key + "\r\n" +
		"Accept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\nContent-Type: application/json\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
}

func TestBodyRoute(t *testing.T) {
	f := startGraph(t, graphRoutes, "", nil)
	f.up.SetReply(gatewaytest.HTTPReply(200, []byte(`{"data":{"counts":{"widgets":1,"gadgets":2}}}`)))
	r := f.raw(post("/graph", "application/json", graphBody))
	last := f.expect(r, 200, nil)
	if string(r.Body) != `{"data":{"counts":{"widgets":1,"gadgets":2}}}` {
		t.Errorf("%q", r.Body)
	}
	assertFields(t, last)
	if last["method"] != "POST" || last["path"] != "/graph" || last["consumer"] != "consumer" || last["key"] != "consumer/upstream#1" ||
		last["decision"] != "allow" || jsonNumber(last["upstream_status"]) != 200 || last["upstream_key"] != "current" ||
		fmt.Sprint(last["query_keys"]) != "[]" {
		t.Errorf("%v", last)
	}
	f.forwarded(f.forwardedPost("/graph", upstreamKey, graphBody))
	f.expect(f.raw(post("/graph", "Application/JSON;charset=UTF-8", `{"\u0071\u0075\u0065\u0072\u0079":"\u0071\u0075ery {\n  counts {\n    widgets\n    gadgets\n  }\n}"}`)), 200, nil)
	f.forwarded(f.forwardedPost("/graph", upstreamKey, graphBody))
	if r := f.raw(post("/graph/small", "application/json", pingBody)); r.Status != 200 {
		t.Errorf("%d", r.Status)
	}
	f.forwarded(f.forwardedPost("/graph/small", upstreamKey, pingBody))
	f.logOmits(consumerKey, upstreamKey)
}

func TestBodyClientFields(t *testing.T) {
	f := startGraph(t, graphRoutes, "", nil)
	r := f.raw(post("/graph", "application/json; charset=utf-8", graphBody, [2]string{"Upgrade", "websocket"},
		[2]string{"Connection", "Upgrade"}, [2]string{"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="},
		[2]string{"Sec-WebSocket-Version", "13"}, [2]string{"Cookie", "session=CANARY"}, [2]string{"X-Forwarded-For", "192.0.2.1"},
		[2]string{"Accept-Encoding", "gzip"}, [2]string{"X-Example-Operation", "secrets"}))
	f.expect(r, 200, nil)
	if bytes.Contains(r.Raw, []byte("101")) || bytes.Contains(r.Raw, []byte("Upgrade")) {
		t.Errorf("%q", r.Raw)
	}
	f.forwarded(f.forwardedPost("/graph", upstreamKey, graphBody))
}

func TestBodyAttacks(t *testing.T) {
	f := startGraph(t, graphRoutes, "", nil)
	for _, c := range []struct {
		ctype, body string
		status      int
		reason      string
	}{
		{"application/json", `{"query":` + strconv.Quote(graphDoc+"\nquery other {\n  secrets\n}") + `,"operationName":"other"}`, 403, "body_keys"},
		{"application/json", `{"query":` + strconv.Quote(graphDoc+"\nquery other {\n  secrets\n}") + `}`, 403, "body_document"},
		{"application/json", `[` + graphBody + `]`, 400, "body_type"},
		{"application/json", `{"query":"{ ping }","\u0071uery":"{ secrets }"}`, 400, "body_duplicate_key"},
		{"application/json", "1", 400, "body_type"},
		{"text/plain", pingBody, 400, "body_content_type"},
		{"", pingBody, 400, "body_content_type"},
		{"application/json", pingDoc, 400, "body_syntax"},
		{"application/json", "\xef\xbb\xbf" + pingBody, 400, "body_bom"},
		{"application/json", pingBody + pingBody, 400, "body_trailing_data"},
		{"application/json", `{"query":NaN}`, 400, "body_non_finite"},
		{"application/json", "{\"query\":\"{ ping \xff}\"}", 400, "body_utf8"},
		{"application/json", `{"query":"{ ping \ud800}"}`, 400, "body_surrogate"},
	} {
		last := f.expect(f.raw(post("/graph", c.ctype, c.body)), c.status, c.reason)
		if last["consumer"] != "consumer" {
			t.Errorf("%q: %v", c.body, last)
		}
	}
	f.expect(f.raw(post("/graph", "application/json", pingBody, [2]string{"Content-Type", "application/json"})), 400, "body_content_type")
	f.forwarded()
}

// padded is body followed by spaces up to n bytes, which strict json allows after the document
func padded(body string, n int) string {
	return body + strings.Repeat(" ", n-len(body))
}

func TestBodyLengths(t *testing.T) {
	f := startGraph(t, graphRoutes, "", nil)
	f.expect(f.raw(post("/graph", "application/json", padded(graphBody, 8192))), 200, nil)
	f.forwarded(f.forwardedPost("/graph", upstreamKey, graphBody))
	// a body over the cap is refused from the head once the key is known, before the route is
	if last := f.expect(f.raw(post("/graph", "application/json", padded(graphBody, 8193))), 400, "body_too_large"); last["consumer"] != "consumer" {
		t.Errorf("%v", last)
	}
	// the route's own limit: refused after the route is known, before the body is read
	f.expect(f.raw(post("/graph/small", "application/json", padded(pingBody, 64))), 200, nil)
	f.forwarded(f.forwardedPost("/graph/small", upstreamKey, pingBody))
	if last := f.expect(f.raw(post("/graph/small", "application/json", padded(pingBody, 65))), 400, "body_too_large"); last["consumer"] != "consumer" {
		t.Errorf("%v", last)
	}
	f.forwarded()
}

func TestBodyShortDeadline(t *testing.T) {
	f := startGraph(t, graphRoutes, "", nil)
	data := post("/graph", "application/json", padded(pingBody, 100))
	c := gatewaytest.Connect(t, f.port)
	c.Write(data[:len(data)-90])
	el, ok := gatewaytest.WaitClosed(c, 4*time.Second)
	if !ok {
		t.Fatal("never closed")
	}
	between(t, "cut", el, 800*time.Millisecond, 1800*time.Millisecond)
	logs := f.s.WaitLogs(1, time.Second)
	if len(logs) != 1 || logs[0]["reason"] != "body_timeout" || logs[0]["status"] != nil || logs[0]["consumer"] != "consumer" ||
		logs[0]["method"] != "POST" || logs[0]["path"] != "/graph" || logs[0]["decision"] != "error" {
		t.Errorf("%v", logs)
	}
	assertFields(t, logs[0])
	f.forwarded()
}

func TestBodyEndsShort(t *testing.T) {
	f := startGraph(t, graphRoutes, "", nil)
	data := post("/graph", "application/json", padded(pingBody, 100))
	for _, cut := range []int{len(data) - 100, len(data) - 1} {
		r := gatewaytest.SendHalfClose(t, f.port, data[:cut])
		if last := f.expect(r, 400, "body_short"); last["consumer"] != "consumer" {
			t.Errorf("%v", last)
		}
	}
	f.forwarded()
}

func TestBodyHeadSizesAndSplits(t *testing.T) {
	f := startGraph(t, graphRoutes, "", nil)
	body := padded(graphBody, 8192)
	base := len(post("/graph", "application/json", body)) - len(body)
	for _, size := range []int{base, 4000, 4095, 4096, 4097, 8000, 8192} {
		data := post("/graph", "application/json", body)
		if size != base {
			data = post("/graph", "application/json", body, [2]string{"X-Pad", strings.Repeat("p", size-base-len("X-Pad: \r\n"))})
		}
		if got := len(data) - len(body); got != size {
			t.Fatalf("head %d, want %d", got, size)
		}
		for _, splits := range [][]int{nil, {size}, {size - 1}, {size + 1}, {size + 4096}, {100, size + 1000, size + 5000}} {
			c := gatewaytest.Connect(t, f.port)
			at := 0
			for _, s := range splits {
				c.Write(data[at:s])
				at = s
				time.Sleep(20 * time.Millisecond)
			}
			c.Write(data[at:])
			r := gatewaytest.ParseResponse(gatewaytest.ReadToEOF(c))
			c.SetLinger(0)
			if r.Status != 200 {
				t.Errorf("head %d, splits %v: %d %v", size, splits, r.Status, f.s.LastLog())
			}
			f.forwarded(f.forwardedPost("/graph", upstreamKey, graphBody))
		}
	}
}

func answerHeaderKey(ok string) func([]byte) []byte {
	return func(head []byte) []byte {
		if bytes.Contains(head, []byte("X-Example-Key: "+ok+"\r\n")) {
			return gatewaytest.HTTPReply(200, []byte(`{"data":{}}`))
		}
		return gatewaytest.HTTPReply(401, nil)
	}
}

func TestBodyReadHoldsNoSlot(t *testing.T) {
	f := startForms(t, graphProfile(nil), []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: graphRoutes}}, upstreamKey, "",
		map[string]any{"timeout_s": 1, "in_flight": 1})
	data := post("/graph", "application/json", padded(pingBody, 100))
	var slow []net.Conn
	for i := 0; i < 3; i++ {
		c := gatewaytest.Connect(t, f.port)
		c.Write(data[:len(data)-10])
		slow = append(slow, c)
	}
	time.Sleep(100 * time.Millisecond)
	f.expect(f.raw(post("/graph", "application/json", pingBody)), 200, nil)
	for _, c := range slow {
		if _, ok := gatewaytest.WaitClosed(c, 4*time.Second); !ok {
			t.Fatal("never closed")
		}
	}
	if n := countReason(f.s.WaitLogs(4, time.Second), "body_timeout"); n != 3 {
		t.Errorf("%d: %v", n, f.s.Logs())
	}
	f.forwarded(f.forwardedPost("/graph", upstreamKey, pingBody))
}

func TestBodyAllowedFramings(t *testing.T) {
	f := startGraph(t, graphRoutes, "", nil)
	for _, c := range []struct {
		version string
		fields  [][2]string
	}{
		{"HTTP/1.0", [][2]string{{"Content-Type", "application/json"}, {"Content-Length", "20"}}},
		{"HTTP/1.1", [][2]string{{"Host", hostHeader}, {"content-type", "application/json"}, {"content-length", "20"}}},
		{"HTTP/1.1", [][2]string{{"Host", hostHeader}, {"CONTENT-TYPE", "application/json"}, {"CONTENT-LENGTH", "20"}}},
		{"HTTP/1.1", [][2]string{{"Host", hostHeader}, {"Content-Type", " \tapplication/json"}, {"Content-Length", " \t20"}}},
	} {
		data := gatewaytest.Request("/graph", "POST", c.version, append(c.fields, [2]string{"X-Example-Key", consumerKey}), []byte(pingBody))
		f.expect(f.raw(data), 200, nil)
		f.forwarded(f.forwardedPost("/graph", upstreamKey, pingBody))
	}
}

func TestBodyRouteQuery(t *testing.T) {
	f := startGraph(t, graphRoutes, "", nil)
	for _, target := range []string{"/graph?x=1", "/graph?"} {
		f.expect(f.raw(post(target, "application/json", pingBody)), 403, "query")
	}
	// a huge declared length is refused from the head alone, before the route and its query
	data := bytes.Replace(post("/graph?x=1", "application/json", pingBody), []byte("Content-Length: 20"),
		[]byte("Content-Length: 4611686018427387904"), 1)
	if last := f.expect(f.raw(data), 400, "body_too_large"); last["consumer"] != "consumer" {
		t.Errorf("%v", last)
	}
	f.forwarded()
}

func TestBodyReset(t *testing.T) {
	f := startGraph(t, graphRoutes, "", nil)
	data := post("/graph", "application/json", padded(pingBody, 100))
	c := gatewaytest.Connect(t, f.port)
	c.Write(data[:len(data)-50])
	time.Sleep(100 * time.Millisecond)
	gatewaytest.ResetClose(c)
	logs := f.s.WaitLogs(1, 2*time.Second)
	if len(logs) != 1 || logs[0]["reason"] != "body_short" || logs[0]["consumer"] != "consumer" {
		t.Errorf("%v", logs)
	}
	f.forwarded()
}

func TestBodyParallel(t *testing.T) {
	f := startForms(t, graphProfile(nil), []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: graphRoutes}}, upstreamKey, "",
		map[string]any{"timeout_s": 2, "in_flight": 16})
	const n = 16
	statuses := make([]int, n)
	done := make(chan struct{})
	for i := 0; i < n; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			b := graphBody
			if i%2 == 1 {
				b = pingBody
			}
			statuses[i] = gatewaytest.Send(t, f.port, post("/graph", "application/json", padded(b, 300+i))).Status
		}()
	}
	for i := 0; i < n; i++ {
		<-done
	}
	time.Sleep(50 * time.Millisecond)
	counts := map[string]int{}
	for _, r := range f.up.Requests() {
		counts[string(r)]++
	}
	if strings.Count(fmt.Sprint(statuses), "200") != n || counts[f.forwardedPost("/graph", upstreamKey, graphBody)] != n/2 ||
		counts[f.forwardedPost("/graph", upstreamKey, pingBody)] != n/2 {
		t.Errorf("%v %d kinds", statuses, len(counts))
	}
}

// a body still arriving when the config is reloaded is matched by the state its head was judged by; the next
// request by the new one
func TestBodyReload(t *testing.T) {
	up := gatewaytest.NewUpstream(t)
	spec := func(docs ...any) gatewaytest.MultiSpec {
		profile := graphProfile(func(routes map[string]any) {
			routes["graph"].(map[string]any)["body"] = map[string]any{"graphql_documents": map[string]any{"documents": docs}}
		})
		return gatewaytest.MultiSpec{Profiles: map[string][]byte{"p": profile}, Upstreams: []gatewaytest.UpstreamSpec{{ID: "upstream",
			Profile: "p", Key: upstreamKey, Port: up.Port(), Fields: map[string]any{"timeout_s": 2},
			Grants: []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: graphRoutes}}}}}
	}
	s := gatewaytest.Start(t, gatewaytest.BuildMulti(t, spec(graphDoc)), gateway.Options{ClientTimeout: 2 * time.Second})
	f := &forms{t: t, s: s, up: up, port: s.Port("upstream")}
	data := post("/graph", "application/json", graphBody)
	c := gatewaytest.Connect(t, f.port)
	c.Write(data[:len(data)-10])
	time.Sleep(100 * time.Millisecond)
	if pending := s.G.Reload(gatewaytest.BuildMulti(t, spec(pingDoc))); len(pending) != 0 {
		t.Fatal(pending)
	}
	c.Write(data[len(data)-10:])
	if r := gatewaytest.ParseResponse(gatewaytest.ReadToEOF(c)); r.Status != 200 {
		t.Errorf("%d %v", r.Status, s.LastLog())
	}
	c.SetLinger(0)
	f.forwarded(f.forwardedPost("/graph", upstreamKey, graphBody))
	f.expect(f.raw(post("/graph", "application/json", graphBody)), 403, "body_document")
	f.expect(f.raw(post("/graph", "application/json", pingBody)), 200, nil)
	f.forwarded(f.forwardedPost("/graph", upstreamKey, pingBody))
}

func TestBodyRouteProjection(t *testing.T) {
	f := startGraph(t, graphRoutes, "", func(routes map[string]any) {
		routes["graph"].(map[string]any)["response"] = map[string]any{"json_project": []any{"data.counts.widgets"}}
	})
	f.up.SetReply(gatewaytest.HTTPReply(200, []byte(`{"data":{"counts":{"widgets":1,"gadgets":2,"secret":"CANARY"}},"extensions":{"x":1}}`)))
	r := f.raw(post("/graph", "application/json", graphBody))
	f.expect(r, 200, nil)
	if string(r.Body) != `{"data":{"counts":{"widgets":1}}}` {
		t.Errorf("%q", r.Body)
	}
	f.forwarded(f.forwardedPost("/graph", upstreamKey, graphBody))
}
