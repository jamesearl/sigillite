package gateway_test

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gatewaytest"
)

func graphHead(fields ...[2]string) [][2]string {
	return append([][2]string{{"Host", hostHeader}, {"X-Example-Key", consumerKey}, {"Content-Type", "application/json"}}, fields...)
}

func cl(values ...string) [][2]string {
	var out [][2]string
	for _, v := range values {
		out = append(out, [2]string{"Content-Length", v})
	}
	return out
}

var pingChunked = fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(pingBody), pingBody)

// ownReply checks that a reply is the gateway's own: HTTP/1.0 with its fixed fields, and no 100 Continue or 101
func ownReply(t *testing.T, what string, r gatewaytest.Response) {
	t.Helper()
	if !bytes.HasPrefix(r.Raw, []byte("HTTP/1.0 ")) || bytes.Contains(r.Raw, []byte("100 Continue")) || r.Status == 101 ||
		strings.Join(r.Names(), ",") != "Content-Type,Content-Length,Cache-Control,Connection" && r.Status != 200 {
		t.Errorf("%s: %q", what, r.Raw)
	}
}

// the framing is judged once the key is known; what the head reader refuses is refused before it
func TestBodyFramings(t *testing.T) {
	f := startGraph(t, graphRoutes, "", nil)
	n := strconv.Itoa(len(pingBody))
	te := func(v string) [2]string { return [2]string{"Transfer-Encoding", v} }
	expect := func(v string) [2]string { return [2]string{"Expect", v} }
	type kase struct {
		version string
		fields  [][2]string
		body    string
		status  int
		reason  string
		// keyed is set when the refusal comes after the key, so the line names the consumer
		keyed bool
	}
	cases := []kase{
		{"HTTP/1.1", nil, pingBody, 400, "body_length", true}, {"HTTP/1.0", nil, pingBody, 400, "body_length", true},
		{"HTTP/1.1", cl("0"), "", 400, "body_length", true}, {"HTTP/1.1", cl("0" + n), pingBody, 400, "body_length", true},
		{"HTTP/1.1", cl(n + " "), pingBody, 400, "body_length", true},
		{"HTTP/1.1", cl(n, n), pingBody, 400, "body_framing", true}, {"HTTP/1.1", cl("0", "0"), "", 400, "body_framing", true},
		{"HTTP/1.1", cl("9223372036854775807"), pingBody, 400, "body_too_large", true},
		// lengths the head reader refuses before anything else, as net/http would
		{"HTTP/1.1", cl("9223372036854775808"), pingBody, 400, "body", false}, {"HTTP/1.1", cl(n + "," + n), pingBody, 400, "body", false},
		{"HTTP/1.1", cl(n, "21"), pingBody, 400, "body", false},
		{"HTTP/1.1", [][2]string{te("chunked")}, pingChunked, 400, "body_framing", true},
		{"HTTP/1.1", append(cl(n), te("chunked")), pingChunked, 400, "body_framing", true},
		{"HTTP/1.1", [][2]string{te("\tChunked\t")}, pingChunked, 400, "body_framing", true},
		{"HTTP/1.1", [][2]string{{"TRANSFER-ENCODING", "chunked"}, {"content-length", n}}, pingChunked, 400, "body_framing", true},
		// any other coding, a list, an empty one, two fields or a trailer is the head reader's under HTTP/1.1
		{"HTTP/1.1", append(cl(n), te("chunked, gzip")), pingChunked, 400, "body", false},
		{"HTTP/1.1", append(cl(n), te("chunked;q=1")), pingChunked, 400, "body", false},
		{"HTTP/1.1", append(cl(n), te("xchunked")), pingChunked, 400, "body", false},
		// HTTP/1.0 has no codings, so every one reaches the gateway, which refuses it
		{"HTTP/1.0", [][2]string{te("chunked")}, pingChunked, 400, "body_framing", true},
		{"HTTP/1.0", append(cl(n), te("gzip")), pingBody, 400, "body_framing", true},
		// any expectation on a body route, after the framing; one other than 100-continue is the head reader's
		{"HTTP/1.1", append(cl(n), expect("100-continue")), "", 417, "expect", true},
		{"HTTP/1.0", append(cl(n), expect("100-continue")), "", 417, "expect", true},
		{"HTTP/1.1", append(cl(n), expect("100-continue, x")), "", 417, "expect", true},
		{"HTTP/1.1", append(cl(n), expect("")), "", 417, "expect", true},
		{"HTTP/1.1", append(cl(n), expect("x")), pingBody, 417, "expect", false},
	}
	for _, c := range cases {
		what := fmt.Sprintf("%s %q", c.version, c.fields)
		r := f.raw(gatewaytest.Request("/graph", "POST", c.version, graphHead(c.fields...), []byte(c.body)))
		ownReply(t, what, r)
		if last := f.s.LastLog(); r.Status != c.status || last["reason"] != c.reason || (last["consumer"] == "consumer") != c.keyed {
			t.Errorf("%s: %d %v", what, r.Status, last)
		}
	}
	f.forwarded()
}

func TestBodyFramingsOffRoute(t *testing.T) {
	f := startGraph(t, graphRoutes, "", nil)
	n := strconv.Itoa(len(pingBody))
	framings := []struct {
		version string
		fields  [][2]string
		body    string
	}{
		{"HTTP/1.1", cl(n), pingBody}, {"HTTP/1.1", cl("0", "0"), ""},
		{"HTTP/1.1", [][2]string{{"Transfer-Encoding", "chunked"}, {"Content-Length", "0"}}, pingChunked},
		{"HTTP/1.0", [][2]string{{"Transfer-Encoding", "gzip"}}, ""},
		{"HTTP/1.0", append(cl(n), [2]string{"Expect", "100-continue"}), pingBody},
	}
	for _, target := range []struct{ method, path string }{
		{"GET", "/status"}, {"HEAD", "/status"}, {"POST", "/status"}, {"GET", "/graph"}, {"PUT", "/graph"}, {"POST", "/Graph"},
		{"POST", "/graph/small/x"}, {"POST", "/console/x"},
	} {
		for _, fr := range framings {
			r := f.raw(gatewaytest.Request(target.path, target.method, fr.version, graphHead(fr.fields...), []byte(fr.body)))
			what := fmt.Sprintf("%s %s %s %q", target.method, target.path, fr.version, fr.fields)
			last := f.expect(r, 400, "body")
			ownReply(t, what, r)
			if target.method == "HEAD" && len(r.Body) != 0 {
				t.Errorf("%s: %q", what, r.Raw)
			}
			if last["consumer"] != "consumer" {
				t.Errorf("%s: %v", what, last)
			}
		}
		f.forwarded()
	}
	// an expectation without a body is no body: the request reaches the rules, and nothing waits for a 100
	for _, version := range []string{"HTTP/1.1", "HTTP/1.0"} {
		r := f.raw(gatewaytest.Request("/status", "GET", version, [][2]string{{"Host", hostHeader}, {"X-Example-Key", consumerKey},
			{"Expect", "100-continue"}}, nil))
		f.expect(r, 200, nil)
		if bytes.Contains(r.Raw, []byte("100 Continue")) {
			t.Errorf("%q", r.Raw)
		}
		f.forwarded(f.head("/status", "X-Example-Key: "+upstreamKey))
	}
}

// without a valid key every path and method answers alike whatever its framing: nothing a client sends before
// the key tells a body route from another path
func TestBodyRouteHiddenWithoutKey(t *testing.T) {
	n := strconv.Itoa(len(pingBody))
	framings := []struct {
		name    string
		version string
		fields  [][2]string
		body    string
	}{
		{"none", "HTTP/1.1", nil, ""}, {"length", "HTTP/1.1", cl(n), pingBody}, {"zero", "HTTP/1.1", cl("0"), ""},
		{"leading zero", "HTTP/1.1", cl("0" + n), pingBody}, {"over the cap", "HTTP/1.1", cl("8193"), ""},
		{"full cap", "HTTP/1.1", cl("8192"), padded(pingBody, 8192)}, {"two lengths", "HTTP/1.1", cl(n, n), pingBody},
		{"chunked", "HTTP/1.1", [][2]string{{"Transfer-Encoding", "chunked"}}, pingChunked},
		{"expect", "HTTP/1.1", append(cl(n), [2]string{"Expect", "100-continue"}), ""},
		{"empty expect", "HTTP/1.1", append(cl(n), [2]string{"Expect", ""}), pingBody},
		{"http/1.0 coding", "HTTP/1.0", append(cl(n), [2]string{"Transfer-Encoding", "gzip"}), pingBody},
		{"text media", "HTTP/1.1", append(cl(n), [2]string{"Content-Type", "text/plain"}), pingBody},
		{"head reader", "HTTP/1.1", cl("+" + n), pingBody},
	}
	targets := []struct{ method, path string }{
		{"POST", "/graph"}, {"POST", "/graph/small"}, {"POST", "/status"}, {"POST", "/nope"}, {"POST", "/console/x"},
		{"POST", "/Graph"}, {"GET", "/graph"}, {"GET", "/status"}, {"PUT", "/graph"}, {"DELETE", "/status"},
	}
	for _, key := range []struct {
		field  [][2]string
		reason string
	}{{nil, "no_token"}, {[][2]string{{"X-Example-Key", wrongKey}}, "unknown_token"}, {[][2]string{{"X-Example-Key", "short"}}, "bad_token"}} {
		for _, fr := range framings {
			// a fresh gateway per framing keeps each one's keyless lines inside the line budget
			f := startGraph(t, graphRoutes, "", nil)
			var first gatewaytest.Response
			var firstReason any
			for i, tg := range targets {
				fields := append(append([][2]string{{"Host", hostHeader}}, key.field...), fr.fields...)
				if fr.name != "text media" {
					fields = append(fields, [2]string{"Content-Type", "application/json"})
				}
				r := f.raw(gatewaytest.Request(tg.path, tg.method, fr.version, fields, []byte(fr.body)))
				last := f.s.LastLog()
				if i == 0 {
					first, firstReason = r, last["reason"]
					want, reason := 401, any(key.reason)
					if fr.name == "head reader" {
						want, reason = 400, "body"
					}
					if r.Status != want || last["reason"] != reason || last["consumer"] != nil {
						t.Errorf("%s, key %q: %d %v", fr.name, key.reason, r.Status, last)
					}
					continue
				}
				if !bytes.Equal(r.Raw, first.Raw) || last["reason"] != firstReason || last["consumer"] != nil {
					t.Errorf("%s, key %q: %s %s answers %q %v, %s %s answers %q %v", fr.name, key.reason, tg.method, tg.path, r.Raw,
						last["reason"], targets[0].method, targets[0].path, first.Raw, firstReason)
				}
			}
			f.forwarded()
		}
	}
}

func TestBodyRefusedBeforeKey(t *testing.T) {
	spy := &compareSpy{}
	h := start(t, setup{compare: spy.compare})
	for _, key := range []string{"", consumerKey} {
		for _, fields := range [][][2]string{cl("1"), {{"Transfer-Encoding", "chunked"}}, cl("00"), append(cl("5"), [2]string{"Expect", "100-continue"})} {
			for _, target := range []struct{ method, path string }{{"POST", "/Sessions"}, {"GET", "/Nope"}} {
				what := fmt.Sprintf("%s %s %q", target.method, target.path, fields)
				r := h.send(request(target.path, fields, key, target.method, "HTTP/1.1", []byte("x")))
				ownReply(t, what, r)
				if last := h.last(); r.Status != 400 || last["reason"] != "body" || last["consumer"] != nil {
					t.Errorf("%s: %d %v", what, r.Status, last)
				}
			}
		}
	}
	if calls := spy.take(); len(calls) != 0 {
		t.Errorf("%d compares", len(calls))
	}
	h.assertNothingForwarded()
	h.assertStatus(h.get("/Sessions", [2]string{"Content-Length", "0"}), 200, "")
}

func paced(c net.Conn, data []byte, pieces int, d time.Duration) {
	size := (len(data) + pieces - 1) / pieces
	for at := 0; at < len(data); at += size {
		c.Write(data[at:min(at+size, len(data))])
		time.Sleep(d / time.Duration(pieces))
	}
}

// the head and the body share one deadline from the connection's start, in either order: a slow head leaves a
// fast body what is left of it, a fast head lets a slow body use all of it, and a body done after it is cut
func TestBodyAndHeadDeadline(t *testing.T) {
	f := startGraph(t, graphRoutes, "", nil)
	data := post("/graph", "application/json", padded(pingBody, 400))
	head := len(data) - 400
	for _, c := range []struct {
		name      string
		send      func(net.Conn)
		status    int
		reason    any
		lo, hi    time.Duration
		forwarded bool
	}{
		{"slow head, fast body", func(c net.Conn) { paced(c, data[:head], 12, 600*time.Millisecond); c.Write(data[head:]) }, 200, nil,
			550 * time.Millisecond, 950 * time.Millisecond, true},
		{"fast head, slow body", func(c net.Conn) { c.Write(data[:head]); paced(c, data[head:], 12, 600*time.Millisecond) }, 200, nil,
			550 * time.Millisecond, 950 * time.Millisecond, true},
		{"fast head, late body", func(c net.Conn) { c.Write(data[:head]); time.Sleep(700 * time.Millisecond); c.Write(data[head:]) }, 200, nil,
			650 * time.Millisecond, 950 * time.Millisecond, true},
		{"slow head, body past the deadline", func(c net.Conn) {
			paced(c, data[:head], 12, 700*time.Millisecond)
			time.Sleep(500 * time.Millisecond)
			c.Write(data[head:])
		}, 0, "body_timeout", 900 * time.Millisecond, 1300 * time.Millisecond, false},
		{"fast head, slow body past the deadline", func(c net.Conn) { c.Write(data[:head]); paced(c, data[head:], 20, 1600*time.Millisecond) },
			0, "body_timeout", 900 * time.Millisecond, 1300 * time.Millisecond, false},
	} {
		conn := gatewaytest.Connect(t, f.port)
		started := time.Now()
		done := make(chan struct{})
		go func() { defer close(done); c.send(conn) }()
		r := gatewaytest.ParseResponse(gatewaytest.ReadToEOF(conn))
		el := time.Since(started)
		<-done
		conn.SetLinger(0)
		if r.Status != c.status || f.s.LastLog()["reason"] != c.reason {
			t.Errorf("%s: %d %v", c.name, r.Status, f.s.LastLog())
		}
		between(t, c.name, el, c.lo, c.hi)
		if c.forwarded {
			f.forwarded(f.forwardedPost("/graph", upstreamKey, pingBody))
		} else {
			f.forwarded()
		}
	}
}

func TestBodyPipelinedRequests(t *testing.T) {
	f := startGraph(t, graphRoutes, "", nil)
	secret := string(post("/graph", "application/json", `{"query":"{ secrets }"}`))
	status := string(gatewaytest.Request("/status", "GET", "HTTP/1.1", [][2]string{{"Host", hostHeader}, {"X-Example-Key", consumerKey}}, nil))
	// a declared length short of the json cuts it: what is read is refused, what follows is never read
	short := bytes.Replace(post("/graph", "application/json", pingBody), []byte("Content-Length: 20"), []byte("Content-Length: 19"), 1)
	for _, c := range []struct {
		first  []byte
		status int
		reason any
		want   []string
	}{
		{post("/graph", "application/json", pingBody), 200, nil, []string{f.forwardedPost("/graph", upstreamKey, pingBody)}},
		{post("/graph", "application/json", `{"query":"{ other }"}`), 403, "body_document", nil},
		{short, 400, "body_syntax", nil},
		{post("/graph", "text/plain", pingBody), 400, "body_content_type", nil},
		{post("/graph/small", "application/json", padded(pingBody, 65)), 400, "body_too_large", nil},
		{post("/status", "application/json", pingBody), 400, "body", nil},
	} {
		for _, after := range []string{secret, status, strings.Repeat("x", 20000)} {
			f.expect(f.raw(append(append([]byte{}, c.first...), after...)), c.status, c.reason)
			f.forwarded(c.want...)
			conn := gatewaytest.Connect(t, f.port)
			conn.Write(c.first)
			time.Sleep(30 * time.Millisecond)
			conn.Write([]byte(after))
			r := gatewaytest.ParseResponse(gatewaytest.ReadToEOF(conn))
			conn.SetLinger(0)
			if r.Status != c.status {
				t.Errorf("%q then %.40q: %d", c.first, after, r.Status)
			}
			f.forwarded(c.want...)
		}
	}
}

func TestDenyRuleOtherMethod(t *testing.T) {
	edit := func(routes map[string]any) {
		routes["console"] = map[string]any{"method": "POST", "path": "/console/run",
			"body": map[string]any{"graphql_documents": map[string]any{"documents": []any{pingDoc}}}}
	}
	for _, c := range []struct {
		routes []string
		// denied is the reason of a GET to a denied path: the rule when the grant has a GET route, else the method
		graph, console string
	}{
		{[]string{"graph", "console", "status"}, "deny:GET /graph", "deny:GET /console/**"},
		{[]string{"graph", "console"}, "method", "method"},
	} {
		f := startGraph(t, c.routes, "", edit)
		key := [2]string{"X-Example-Key", consumerKey}
		upgrade := [][2]string{key, {"Upgrade", "websocket"}, {"Connection", "Upgrade"}, {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="},
			{"Sec-WebSocket-Version", "13"}}
		for target, reason := range map[string]string{"/graph": c.graph, "/graph?query=query+counts": c.graph, "/console/run": c.console} {
			f.expect(f.send(target, key), 403, reason)
			f.expect(f.send(target, upgrade...), 403, reason)
			f.expect(f.raw(gatewaytest.Request(target, "HEAD", "HTTP/1.1", [][2]string{{"Host", hostHeader}, key}, nil)), 403, "method")
		}
		f.forwarded()
		f.expect(f.raw(post("/graph", "application/json", pingBody)), 200, nil)
		f.forwarded(f.forwardedPost("/graph", upstreamKey, pingBody))
		f.expect(f.raw(post("/console/run", "application/json", pingBody)), 200, nil)
		f.forwarded(f.forwardedPost("/console/run", upstreamKey, pingBody))
		// a POST beside the route under the same deny rule is no route
		f.expect(f.raw(post("/console/other", "application/json", pingBody)), 400, "body")
		f.expect(f.raw(gatewaytest.Request("/console/other", "POST", "HTTP/1.1", [][2]string{{"Host", hostHeader}, key}, nil)), 403, "no_rule")
		f.forwarded()
	}
}

// a body route without retry sends its body once even with a second upstream key; with retry, the second send
// carries the same rebuilt body, and both share one upstream deadline
func TestBodyRetry(t *testing.T) {
	retrying := func(routes map[string]any) {
		routes["graph"].(map[string]any)["body"].(map[string]any)["retry"] = true
	}
	for _, c := range []struct {
		edit     func(map[string]any)
		delay    time.Duration
		status   int
		reason   any
		upstream any
		key      string
		retry    any
		keys     []string
	}{
		{nil, 0, 502, "upstream_auth", 401.0, "current", nil, []string{upstreamKey}},
		{retrying, 0, 200, nil, 200.0, "previous", "current", []string{upstreamKey, previousKey}},
		// each attempt takes 700 ms of the 1 s timeout; the first is refused
		{retrying, 700 * time.Millisecond, 504, "upstream_timeout", nil, "previous", "current", []string{upstreamKey, previousKey}},
	} {
		f := startGraph(t, graphRoutes, previousKey, c.edit)
		f.up.SetDelay(c.delay)
		f.up.SetResponder(answerHeaderKey(previousKey))
		started := time.Now()
		last := f.expect(f.raw(post("/graph", "application/json", " "+graphBody+"\n")), c.status, c.reason)
		if c.delay > 0 {
			between(t, "timeout", time.Since(started), 900*time.Millisecond, 1300*time.Millisecond)
		}
		if last["upstream_key"] != c.key || last["upstream_retry"] != c.retry || last["upstream_status"] != c.upstream {
			t.Errorf("%v", last)
		}
		time.Sleep(c.delay)
		var want []string
		for _, k := range c.keys {
			want = append(want, f.forwardedPost("/graph", k, graphBody))
		}
		f.forwarded(want...)
	}
	f := startGraph(t, graphRoutes, previousKey, retrying)
	f.up.SetReply(gatewaytest.HTTPReply(500, nil))
	f.expect(f.raw(post("/graph", "application/json", pingBody)), 502, "upstream_status")
	f.forwarded(f.forwardedPost("/graph", upstreamKey, pingBody))
	// the key a retried request found working is tried first by a body request too, which then needs no retry
	f = startGraph(t, graphRoutes, previousKey, nil)
	f.up.SetResponder(answerHeaderKey(previousKey))
	f.expect(f.send("/status", [2]string{"X-Example-Key", consumerKey}), 200, nil)
	f.up.Clear()
	if last := f.expect(f.raw(post("/graph", "application/json", pingBody)), 200, nil); last["upstream_key"] != "previous" || last["upstream_retry"] != nil {
		t.Errorf("%v", last)
	}
	f.forwarded(f.forwardedPost("/graph", previousKey, pingBody))
}
