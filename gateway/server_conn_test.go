package gateway_test

import (
	"bytes"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
	"github.com/jamesearl/sigillite/httphead"
)

func (h *harness) timeouts() []map[string]any {
	var out []map[string]any
	for _, l := range h.logs() {
		if l["reason"] == "client_timeout" {
			out = append(out, l)
		}
	}
	return out
}

func (h *harness) waitTimeouts(n int) []map[string]any {
	waitFor(func() bool { return len(h.timeouts()) >= n })
	return h.timeouts()
}

func between(t *testing.T, what string, got, lo, hi time.Duration) {
	t.Helper()
	if got < lo || got > hi {
		t.Errorf("%s: %v outside %v..%v", what, got, lo, hi)
	}
}

func TestHeadDrip(t *testing.T) {
	h := start(t, setup{clientTimeout: time.Second})
	for i, c := range []struct {
		sent, drip string
		method     any
		path       string
	}{
		{"GET /Sessions HTTP/1.1\r\nX-Drip: ", "a", "GET", "/Sessions"},
		{"GET /", "a", nil, ""},
		{"GET /Sessions HTTP/1.1\r\n", "X-A: v\r\n", "GET", "/Sessions"},
	} {
		conn := connect(t, h.port)
		conn.Write([]byte(c.sent))
		el, ok := gatewaytest.DripUntilClosed(conn, 100*time.Millisecond, 4*time.Second, []byte(c.drip))
		if !ok {
			t.Fatalf("%q: never closed", c.sent)
		}
		between(t, fmt.Sprintf("%q: cut", c.sent), el, 800*time.Millisecond, 1800*time.Millisecond)
		recs := h.waitTimeouts(i + 1)
		if len(recs) != i+1 {
			t.Fatalf("%q: %v", c.sent, recs)
		}
		if rec := recs[i]; rec["method"] != c.method || rec["path"] != c.path || rec["status"] != nil || rec["consumer"] != nil {
			t.Errorf("%q: %v", c.sent, rec)
		}
	}
	h.assertNothingForwarded()
}

func TestHeadBudgetNoLineEnd(t *testing.T) {
	h := start(t, setup{clientTimeout: time.Second})
	c := connect(t, h.port)
	started := time.Now()
	start := "GET /Sessions HTTP/1.1\r\nX-Pad: "
	c.Write([]byte(start + strings.Repeat("a", httphead.MaxHeadBytes-len(start))))
	r := gatewaytest.ParseResponse(gatewaytest.ReadToEOF(c))
	if r.Status != 431 || time.Since(started) > 500*time.Millisecond || h.last()["reason"] != "headers_too_large" {
		t.Errorf("%d %v %v", r.Status, time.Since(started), h.last())
	}
	c = connect(t, h.port)
	c.Write([]byte(start + strings.Repeat("a", httphead.MaxHeadBytes-len(start)-1)))
	el, ok := gatewaytest.WaitClosed(c, 4*time.Second)
	if !ok || el < 800*time.Millisecond {
		t.Errorf("one byte under: %v %v", el, ok)
	}
	if len(h.waitTimeouts(1)) != 1 {
		t.Error("one byte under: no timeout line")
	}
}

func TestReplyFullTimeout(t *testing.T) {
	h := start(t, setup{clientTimeout: time.Second})
	body := bytes.Repeat([]byte("x"), gateway.MaxUpstreamBody)
	h.up.SetReply(gatewaytest.HTTPReply(200, body))
	h.s.SetSendBuffer("upstream", 65536)
	c := connect(t, h.port)
	c.Write([]byte("GET /Sessions HTTP/1.1\r\nHost: " + hostHeader + "\r\nAuthorization: " + sdkHeader(consumerKey) + "\r\n"))
	time.Sleep(750 * time.Millisecond)
	c.Write([]byte("X-A: v"))
	time.Sleep(100 * time.Millisecond)
	c.Write([]byte("\r\n\r\n"))
	time.Sleep(500 * time.Millisecond)
	r := gatewaytest.ParseResponse(gatewaytest.ReadToEOF(c))
	if r.Status != 200 || len(r.Body) != len(body) {
		t.Errorf("%d %d", r.Status, len(r.Body))
	}
}

type replyHarness struct {
	*harness
	timeout time.Duration
	body    []byte
	request []byte
}

func startReply(t *testing.T, timeout time.Duration) *replyHarness {
	h := start(t, setup{clientTimeout: timeout, inFlight: 16})
	r := &replyHarness{harness: h, timeout: timeout, body: bytes.Repeat([]byte("x"), gateway.MaxUpstreamBody),
		request: request("/Sessions", nil, consumerKey, "GET", "HTTP/1.1", nil)}
	h.up.SetReply(gatewaytest.HTTPReply(200, r.body))
	return r
}

func (r *replyHarness) replies() []map[string]any {
	var out []map[string]any
	for _, l := range r.logs() {
		if l["status"] != nil {
			out = append(out, l)
		}
	}
	return out
}

func (r *replyHarness) waitReplies(n int) []map[string]any {
	deadline := time.Now().Add(gatewaytest.Step + r.timeout)
	for time.Now().Before(deadline) && len(r.replies()) < n {
		time.Sleep(10 * time.Millisecond)
	}
	return r.replies()
}

func (r *replyHarness) client(rcvbuf int) *net.TCPConn {
	return gatewaytest.NonReader(r.t, r.port, r.request, rcvbuf)
}

func (r *replyHarness) assertQueuesEmpty() {
	r.t.Helper()
	deadline := time.Now().Add(time.Second)
	nonzero := func() []int {
		var out []int
		for _, q := range gatewaytest.SendQueues(r.port) {
			if q != 0 {
				out = append(out, q)
			}
		}
		return out
	}
	for time.Now().Before(deadline) && len(nonzero()) > 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if q := nonzero(); len(q) > 0 {
		r.t.Errorf("queued %v", q)
	}
}

func (r *replyHarness) assertCut(rec map[string]any) {
	r.t.Helper()
	if jsonNumber(rec["status"]) != 200 || rec["decision"] != "allow" || rec["reason"] != "client_write_timeout" ||
		jsonNumber(rec["upstream_status"]) != 200 {
		r.t.Errorf("%v", rec)
	}
	if jsonNumber(rec["bytes"]) >= len(r.body) {
		r.t.Errorf("bytes %v", rec["bytes"])
	}
	ms := rec["ms"].(float64)
	if ms < float64(r.timeout.Milliseconds()) || ms > float64(r.timeout.Milliseconds())+1000 {
		r.t.Errorf("ms %v", ms)
	}
}

func (r *replyHarness) assertSlotsFree() {
	r.t.Helper()
	if !waitFor(func() bool { return r.s.G.OpenConnections() == 0 }) {
		r.t.Errorf("%d connections open", r.s.G.OpenConnections())
	}
}

func TestSendQueues(t *testing.T) {
	for _, reset := range []bool{false, true} {
		ln, _ := net.Listen("tcp4", "127.0.0.1:0")
		port := ln.Addr().(*net.TCPAddr).Port
		client := gatewaytest.NonReader(t, port, []byte("x"), 4096)
		sc, err := ln.Accept()
		ln.Close()
		if err != nil {
			t.Fatal(err)
		}
		server := sc.(*net.TCPConn)
		buf := make([]byte, 1)
		server.Read(buf)
		server.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		chunk := bytes.Repeat([]byte("x"), 65536)
		for {
			if _, err := server.Write(chunk); err != nil {
				break
			}
		}
		sum := func() int {
			n := 0
			for _, q := range gatewaytest.SendQueues(port) {
				n += q
			}
			return n
		}
		if sum() <= 65536 {
			t.Fatalf("queued %d", sum())
		}
		if reset {
			gatewaytest.ResetClose(server)
			time.Sleep(100 * time.Millisecond)
			if sum() != 0 {
				t.Errorf("reset close left %d", sum())
			}
		} else {
			server.Close()
			time.Sleep(100 * time.Millisecond)
			if sum() <= 65536 {
				t.Errorf("a plain close dropped the queue: %d", sum())
			}
		}
		client.Close()
	}
}

func TestReplyTakenInFull(t *testing.T) {
	r := startReply(t, 1500*time.Millisecond)
	resp := r.get("/Sessions")
	if resp.Status != 200 || len(resp.Body) != len(r.body) {
		t.Fatalf("%d %d", resp.Status, len(resp.Body))
	}
	recs := r.replies()
	if len(recs) != 1 || recs[0]["reason"] != nil || jsonNumber(recs[0]["bytes"]) != len(r.body) || recs[0]["ms"].(float64) >= 1500 {
		t.Errorf("%v", recs)
	}
	r.assertQueuesEmpty()
	for i, target := range []string{"/System/Ping", "/Auth/Keys", "/Nope"} {
		r.get(target)
		if n := len(r.replies()); n != i+2 {
			t.Errorf("%s: %d lines, want %d", target, n, i+2)
		}
	}
}

func TestReplySmallUnread(t *testing.T) {
	r := startReply(t, 1500*time.Millisecond)
	c := gatewaytest.NonReader(t, r.port, request("/Sessions", nil, "", "GET", "HTTP/1.1", nil), 4096)
	recs := r.waitReplies(1)
	if len(recs) != 1 || jsonNumber(recs[0]["status"]) != 401 || recs[0]["reason"] != "no_token" ||
		jsonNumber(recs[0]["bytes"]) != len(`{"error":"unauthorized"}`) || recs[0]["ms"].(float64) >= 500 {
		t.Errorf("%v", recs)
	}
	how, got := gatewaytest.Ending(c, gatewaytest.Step)
	if how != "eof" || got <= len(`{"error":"unauthorized"}`) {
		t.Errorf("%s %d", how, got)
	}
}

// the write and the wait for the client's acknowledgements share one deadline from the write's start, and the
// connection keeps its slot until then; a reply still unacknowledged at the deadline is reset on close and logged
// with the body bytes the client took.
func TestReplyNeverRead(t *testing.T) {
	for _, c := range []struct {
		name       string
		sendBuffer int
	}{{"default send buffer", 0}, {"full send buffer", 65536}} {
		t.Run(c.name, func(t *testing.T) {
			r := startReply(t, 1500*time.Millisecond)
			if c.sendBuffer != 0 {
				r.s.SetSendBuffer("upstream", c.sendBuffer)
			}
			conn := r.client(4096)
			recs := r.waitReplies(1)
			if len(recs) != 1 {
				t.Fatalf("%v", recs)
			}
			r.assertCut(recs[0])
			if jsonNumber(recs[0]["bytes"]) >= 65536 {
				t.Errorf("%v", recs[0]["bytes"])
			}
			if how, _ := gatewaytest.Ending(conn, gatewaytest.Step); how != "reset" {
				t.Errorf("%s", how)
			}
			r.assertQueuesEmpty()
			r.assertStatus(r.get("/Sessions"), 200, "")
			r.assertSlotsFree()
		})
	}
}

func TestReplySlowReaderCut(t *testing.T) {
	r := startReply(t, 1500*time.Millisecond)
	r.s.SetSendBuffer("upstream", 65536)
	c := r.client(4096)
	got, started, result := 0, time.Now(), ""
	buf := make([]byte, 4096)
	for result == "" && time.Since(started) < r.timeout+gatewaytest.Step {
		c.SetReadDeadline(time.Now().Add(gatewaytest.Step))
		n, err := c.Read(buf)
		got += n
		switch {
		case err == nil:
			time.Sleep(50 * time.Millisecond)
		case isReset(err):
			result = "reset"
		default:
			result = "eof"
		}
	}
	if result != "reset" {
		t.Fatalf("%s", result)
	}
	recs := r.waitReplies(1)
	r.assertCut(recs[0])
	if b := jsonNumber(recs[0]["bytes"]); b < got-200-8192 || b > got {
		t.Errorf("logged %d, read %d", b, got)
	}
	r.assertQueuesEmpty()
}

func isReset(err error) bool {
	return err != nil && strings.Contains(err.Error(), "reset")
}

func TestReplySlowReaderDone(t *testing.T) {
	r := startReply(t, 1500*time.Millisecond)
	r.s.SetSendBuffer("upstream", 65536)
	c := r.client(65536)
	var data []byte
	buf := make([]byte, 65536)
	for {
		c.SetReadDeadline(time.Now().Add(gatewaytest.Step))
		n, err := c.Read(buf)
		data = append(data, buf[:n]...)
		if err != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	resp := gatewaytest.ParseResponse(data)
	if resp.Status != 200 || !bytes.Equal(resp.Body, r.body) {
		t.Fatalf("%d %d", resp.Status, len(resp.Body))
	}
	recs := r.waitReplies(1)
	if recs[0]["reason"] != nil || jsonNumber(recs[0]["bytes"]) != len(r.body) {
		t.Errorf("%v", recs[0])
	}
}

func TestReplyClientReset(t *testing.T) {
	r := startReply(t, 1500*time.Millisecond)
	for _, blocked := range []bool{false, true} {
		if blocked {
			r.s.SetSendBuffer("upstream", 65536)
		}
		before := len(r.replies())
		c := r.client(4096)
		c.SetReadDeadline(time.Now().Add(gatewaytest.Step))
		c.Read(make([]byte, 4096))
		time.Sleep(100 * time.Millisecond)
		gatewaytest.ResetClose(c)
		resetAt := time.Now()
		recs := r.waitReplies(before + 1)
		if time.Since(resetAt) > 500*time.Millisecond {
			t.Errorf("blocked %v: logged after %v", blocked, time.Since(resetAt))
		}
		rec := recs[before]
		if jsonNumber(rec["status"]) != 200 || rec["reason"] != "client_write_error" || jsonNumber(rec["bytes"]) >= len(r.body) ||
			rec["ms"].(float64) >= 1500 {
			t.Errorf("blocked %v: %v", blocked, rec)
		}
	}
	r.assertQueuesEmpty()
	r.assertSlotsFree()
}

func TestReplyClientGone(t *testing.T) {
	r := startReply(t, 1500*time.Millisecond)
	r.up.SetDelay(300 * time.Millisecond)
	for _, c := range []struct {
		end              string
		reply            []byte
		status           int
		decision, reason string
	}{
		{"close", gatewaytest.HTTPReply(200, r.body), 200, "allow", "client_write_error"},
		{"close", gatewaytest.HTTPReply(500, []byte("x")), 502, "error", "upstream_status"},
		// a client that resets while the upstream answers: the reply's first write fails with nothing sent, and the
		// line says so
		{"reset", gatewaytest.HTTPReply(200, r.body), 200, "allow", "client_write_error"},
		{"reset", gatewaytest.HTTPReply(200, []byte("[]")), 200, "allow", "client_write_error"},
	} {
		r.up.SetReply(c.reply)
		r.up.Clear()
		before := len(r.replies())
		conn := connect(t, r.port)
		conn.Write(r.request)
		if !r.up.WaitFor(1) {
			t.Fatal("no upstream request")
		}
		if c.end == "reset" {
			gatewaytest.ResetClose(conn)
		} else {
			conn.Close()
		}
		recs := r.waitReplies(before + 1)
		if len(recs) != before+1 {
			t.Fatalf("%s, %d bytes upstream: %v", c.end, len(c.reply), recs)
		}
		rec := recs[before]
		if jsonNumber(rec["status"]) != c.status || rec["decision"] != c.decision || rec["reason"] != c.reason || jsonNumber(rec["bytes"]) != 0 ||
			rec["ms"].(float64) >= 800 {
			t.Errorf("%s, %d bytes upstream: %v", c.end, len(c.reply), rec)
		}
	}
	r.assertQueuesEmpty()
	r.assertSlotsFree()
}

func TestReplyHoldsSlot(t *testing.T) {
	r := startReply(t, 4*time.Second)
	var clients []*net.TCPConn
	for n := 1; n <= 16; n++ {
		clients = append(clients, r.client(4096))
		if !r.up.WaitFor(n) {
			t.Fatalf("upstream saw %d", len(r.up.Requests()))
		}
	}
	time.Sleep(200 * time.Millisecond)
	if resp := r.get("/Sessions"); resp.Status != 0 || len(resp.Raw) != 0 {
		t.Errorf("%+v", resp)
	}
	refusals := 0
	for _, l := range r.logs() {
		if l["event"] == "connection_refused" {
			refusals++
		}
	}
	if refusals != 1 || len(r.replies()) != 0 {
		t.Errorf("refusals %d replies %d", refusals, len(r.replies()))
	}
	recs := r.waitReplies(16)
	if len(recs) != 16 {
		t.Fatalf("%d", len(recs))
	}
	for _, rec := range recs {
		r.assertCut(rec)
	}
	for _, c := range clients {
		if how, _ := gatewaytest.Ending(c, gatewaytest.Step); how != "reset" {
			t.Errorf("%s", how)
		}
	}
	r.assertQueuesEmpty()
	r.assertSlotsFree()
}

func TestSilentClose(t *testing.T) {
	h := start(t, setup{clientTimeout: 3 * time.Second})
	hold := gateway.FirstByte - 600*time.Millisecond
	c := connect(t, h.port)
	time.Sleep(hold)
	c.Close()
	logs := h.s.WaitLogs(1, gatewaytest.Step)
	time.Sleep(300 * time.Millisecond)
	if logs = h.logs(); len(logs) != 1 {
		t.Fatalf("%v", logs)
	}
	rec := logs[0]
	want := map[string]any{"upstream": "upstream", "consumer": nil, "method": nil, "path": "", "query_keys": nil, "decision": "error",
		"reason": "quiet_close", "status": nil, "upstream_status": nil, "bytes": 0.0}
	for k, v := range want {
		if rec[k] != v {
			t.Errorf("%s: %v", k, rec[k])
		}
	}
	assertFields(t, rec)
	if ms := rec["ms"].(float64); ms < float64((hold-300*time.Millisecond).Milliseconds()) || ms >= float64(gateway.FirstByte.Milliseconds()) {
		t.Errorf("ms %v", ms)
	}
}

func TestSilentHold(t *testing.T) {
	h := start(t, setup{clientTimeout: 3 * time.Second})
	c := connect(t, h.port)
	el, ok := gatewaytest.WaitClosed(c, gatewaytest.Step)
	if !ok {
		t.Fatal("never closed")
	}
	between(t, "cut", el, gateway.FirstByte-100*time.Millisecond, gateway.FirstByte+800*time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	logs := h.logs()
	if len(logs) != 1 || logs[0]["reason"] != "first_byte_timeout" || logs[0]["status"] != nil || logs[0]["path"] != "" ||
		logs[0]["method"] != nil || logs[0]["decision"] != "error" || logs[0]["upstream_status"] != nil || logs[0]["bytes"] != 0.0 {
		t.Fatalf("%v", logs)
	}
	assertFields(t, logs[0])
	if ms := logs[0]["ms"].(float64); ms < float64(gateway.FirstByte.Milliseconds()) || ms > float64(gateway.FirstByte.Milliseconds())+800 {
		t.Errorf("ms %v", ms)
	}
}

func TestSilentHoldLines(t *testing.T) {
	h := start(t, setup{clientTimeout: 3 * time.Second})
	var cs []*net.TCPConn
	for i := 0; i < 3; i++ {
		cs = append(cs, connect(t, h.port))
	}
	time.Sleep(gateway.FirstByte - 500*time.Millisecond)
	cs[0].Close()
	if logs := h.s.WaitLogs(3, gatewaytest.Step); strings.Join(reasons(logs), ",") != "quiet_close,first_byte_timeout,first_byte_timeout" {
		t.Errorf("%v", reasons(logs))
	}
}

// a first byte inside the first-byte deadline gives the head the rest of the client timeout
func TestSilentFirstByteInTime(t *testing.T) {
	h := start(t, setup{clientTimeout: 3 * time.Second})
	c := connect(t, h.port)
	time.Sleep(gateway.FirstByte - 400*time.Millisecond)
	c.Write([]byte("G"))
	el, ok := gatewaytest.WaitClosed(c, gatewaytest.Step)
	if !ok {
		t.Fatal("never closed")
	}
	between(t, "cut", el, 3*time.Second-gateway.FirstByte, 3*time.Second)
	if logs := h.s.WaitLogs(1, gatewaytest.Step); len(logs) != 1 || logs[0]["reason"] != "client_timeout" || logs[0]["ms"].(float64) < 2900 {
		t.Errorf("%v", logs)
	}
}

// a client timeout shorter than the first-byte deadline cuts a silent connection at the client timeout
func TestSilentShortClientTimeout(t *testing.T) {
	h := start(t, setup{clientTimeout: 400 * time.Millisecond})
	c := connect(t, h.port)
	el, ok := gatewaytest.WaitClosed(c, gatewaytest.Step)
	if !ok {
		t.Fatal("never closed")
	}
	between(t, "cut", el, 300*time.Millisecond, 900*time.Millisecond)
	if logs := h.s.WaitLogs(1, gatewaytest.Step); len(logs) != 1 || logs[0]["reason"] != "first_byte_timeout" {
		t.Errorf("%v", logs)
	}
}

func TestSilentResetAfterByte(t *testing.T) {
	h := start(t, setup{clientTimeout: 3 * time.Second})
	c := connect(t, h.port)
	c.Write([]byte("GET /Sess"))
	time.Sleep(100 * time.Millisecond)
	gatewaytest.ResetClose(c)
	if logs := h.s.WaitLogs(1, gatewaytest.Step); len(logs) != 1 || logs[0]["reason"] != "client_closed" {
		t.Errorf("%v", logs)
	}
}

// hold opens n connections that each send one byte, so they keep their slots until the head deadline
func (h *harness) hold(n int) []*net.TCPConn {
	var out []*net.TCPConn
	for i := 0; i < n; i++ {
		c := connect(h.t, h.port)
		c.Write([]byte("G"))
		out = append(out, c)
	}
	return out
}

func (h *harness) refusals() []map[string]any {
	var out []map[string]any
	for _, l := range h.logs() {
		if l["event"] == "connection_refused" {
			out = append(out, l)
		}
	}
	return out
}

func (h *harness) getWhenAdmitted() gatewaytest.Response {
	deadline := time.Now().Add(gatewaytest.Step)
	var r gatewaytest.Response
	for time.Now().Before(deadline) {
		if r = h.get("/Sessions"); r.Status != 0 {
			return r
		}
		time.Sleep(20 * time.Millisecond)
	}
	return r
}

func TestCapLimit(t *testing.T) {
	h := start(t, setup{clientTimeout: 5 * time.Second})
	for i := 0; i < 48; i++ {
		h.assertStatus(h.get("/Sessions"), 200, "")
	}
	h.up.Clear()
	held := h.hold(16)
	waitFor(func() bool { return h.s.G.OpenConnections() == 16 })
	for i := 0; i < 3; i++ {
		if r := h.get("/Sessions"); r.Status != 0 || len(r.Raw) != 0 {
			t.Errorf("%+v", r)
		}
	}
	refs := h.refusals()
	if len(refs) != 3 {
		t.Fatalf("%v", refs)
	}
	for i, ref := range refs {
		if len(ref) != 5 || ref["peer"] != "127.0.0.1" || jsonNumber(ref["refused"]) != i+1 || ref["upstream"] != "upstream" || ref["ts"] == nil {
			t.Errorf("refusal %d: %v", i+1, ref)
		}
	}
	h.assertNothingForwarded()
	held[0].Close()
	h.assertStatus(h.getWhenAdmitted(), 200, "")
	if n := len(h.up.Requests()); n != 1 {
		t.Errorf("%d", n)
	}
}

// a client that has read its whole reply and the end of its connection may connect again at once, so clients
// that each hold one connection at a time never meet the cap
func TestCapReconnect(t *testing.T) {
	const clients, each = 8, 1000
	h := start(t, setup{clientTimeout: 5 * time.Second, maxConns: clients, inFlight: clients, timeout: 5})
	var bad atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < each; j++ {
				if h.get("/Sessions").Status != 200 {
					bad.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if n := len(h.refusals()); bad.Load() != 0 || n != 0 {
		t.Errorf("%d answers other than 200, %d refused connections", bad.Load(), n)
	}
}

func TestCapPerUpstream(t *testing.T) {
	ups := map[string]*gatewaytest.Upstream{"alpha": gatewaytest.NewUpstream(t), "beta": gatewaytest.NewUpstream(t)}
	p := &pair{t: t, ups: ups, keys: map[string]string{"alpha": consumerKey, "beta": otherKey}}
	p.s = gatewaytest.Start(t, gatewaytest.BuildMulti(t, pairSpec(ups, 6, map[string]int{"alpha": 2})), gateway.Options{ClientTimeout: 5 * time.Second})
	p.hold("alpha", 2)
	waitFor(func() bool { return p.s.G.OpenConnections() == 2 })
	for i := 0; i < 10; i++ {
		if r := p.get("alpha"); r.Status != 0 {
			t.Errorf("alpha over its cap: %d", r.Status)
		}
	}
	if a, b := len(p.lines("alpha", "event", "connection_refused")), len(p.lines("beta", "event", "connection_refused")); a != 10 || b != 0 {
		t.Errorf("refusals: alpha %d, beta %d", a, b)
	}
	if r := p.get("beta"); r.Status != 200 {
		t.Errorf("beta during alpha's flood: %d", r.Status)
	}
	p.hold("beta", 4)
	waitFor(func() bool { return p.s.G.OpenConnections() == 6 })
	if r := p.get("beta"); r.Status != 0 {
		t.Errorf("beta over its cap: %d", r.Status)
	}
	if n := p.s.G.OpenConnections(); n != 6 {
		t.Errorf("%d open of a total of 6", n)
	}
	if b := len(p.lines("beta", "event", "connection_refused")); b != 1 {
		t.Errorf("beta refusals %d", b)
	}
	if pending := p.s.G.Reload(gatewaytest.BuildMulti(t, pairSpec(ups, 8, map[string]int{"alpha": 4}))); len(pending) != 0 {
		t.Fatal(pending)
	}
	if r := p.get("alpha"); r.Status != 200 {
		t.Errorf("alpha after the reload: %d", r.Status)
	}
	p.hold("alpha", 2)
	waitFor(func() bool { return p.s.G.OpenConnections() == 8 })
	if r := p.get("alpha"); r.Status != 0 {
		t.Errorf("alpha over its new cap: %d", r.Status)
	}
}

func TestCapBurst(t *testing.T) {
	const limit, burst = 4, 24
	h := start(t, setup{clientTimeout: 5 * time.Second, maxConns: limit, inFlight: burst, timeout: 5})
	h.up.Hold()
	var peak atomic.Int64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if n := int64(h.s.G.OpenConnections()); n > peak.Load() {
				peak.Store(n)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	statuses := make(chan int, burst)
	var ready, wg sync.WaitGroup
	ready.Add(1)
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ready.Wait()
			statuses <- h.get("/Sessions").Status
		}()
	}
	ready.Done()
	if !h.up.WaitFor(limit) || !waitFor(func() bool { return len(h.refusals()) == burst-limit }) {
		t.Fatalf("upstream %d, refusals %d", len(h.up.Requests()), len(h.refusals()))
	}
	h.up.Release()
	wg.Wait()
	close(stop)
	<-sampled
	close(statuses)
	counts := map[int]int{}
	for s := range statuses {
		counts[s]++
	}
	if counts[200] != limit || counts[0] != burst-limit || len(h.up.Requests()) != limit {
		t.Errorf("%v, %d forwarded", counts, len(h.up.Requests()))
	}
	if peak.Load() > limit {
		t.Errorf("peak %d", peak.Load())
	}
	var totals []int
	for _, r := range h.refusals() {
		totals = append(totals, jsonNumber(r["refused"]))
	}
	sort.Ints(totals)
	for i, n := range totals {
		if n != i+1 {
			t.Errorf("refusal totals %v", totals)
			break
		}
	}
	if !waitFor(func() bool { return h.s.G.OpenConnections() == 0 }) {
		t.Errorf("%d open", h.s.G.OpenConnections())
	}
	h.assertStatus(h.getWhenAdmitted(), 200, "")
}

// a handler that faults returns its slot every time: more faults than the cap leave the cap whole
func TestCapHandlerFaults(t *testing.T) {
	var broken atomic.Bool
	broken.Store(true)
	clock := func() time.Time {
		if broken.Load() {
			panic(secretError{"fault"})
		}
		return gatewaytest.Clock()
	}
	h := start(t, setup{clientTimeout: 5 * time.Second, clock: clock})
	for i := 0; i < 20; i++ {
		if r := h.get("/Sessions"); r.Status != 0 {
			t.Fatalf("%d", r.Status)
		}
	}
	faults := func() int {
		n := 0
		for _, l := range h.logs() {
			if l["event"] == "handler_error" {
				n++
			}
		}
		return n
	}
	if !waitFor(func() bool { return faults() == 20 }) {
		t.Fatalf("%d faults", faults())
	}
	broken.Store(false)
	h.hold(15)
	waitFor(func() bool { return h.s.G.OpenConnections() == 15 })
	h.assertStatus(h.get("/Sessions"), 200, "")
	if n := len(h.refusals()); n != 0 {
		t.Errorf("%d refusals", n)
	}
}
