package gateway_test

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
)

func TestOKReply(t *testing.T) {
	h := start(t, setup{timeout: 0.5})
	body := append([]byte(`[{"UserName":"élève","Id":"x"}]`), 0x00, 0xff)
	h.up.SetReply(gatewaytest.HTTPReply(200, body, [2]string{"Content-Type", "application/json; charset=utf-8"},
		[2]string{"Set-Cookie", "a=b"}, [2]string{"Server", "Upstream"}, [2]string{"X-Response-Time-ms", "3"},
		[2]string{"Access-Control-Allow-Origin", "*"}))
	r := h.get("/Sessions")
	if !bytes.HasPrefix(r.Raw, []byte("HTTP/1.0 200 OK\r\n")) || !bytes.Equal(r.Body, body) {
		t.Fatalf("%+v", r)
	}
	want := [][2]string{{"Content-Type", "application/json; charset=utf-8"}, {"Content-Length", strconv.Itoa(len(body))},
		{"Cache-Control", "no-store"}, {"Connection", "close"}}
	if fmt.Sprint(r.Headers) != fmt.Sprint(want) {
		t.Errorf("%q", r.Headers)
	}
	l := h.last()
	if jsonNumber(l["upstream_status"]) != 200 || jsonNumber(l["bytes"]) != len(body) || l["decision"] != "allow" || l["reason"] != nil {
		t.Errorf("%v", l)
	}
}

func TestContentType(t *testing.T) {
	h := start(t, setup{})
	for _, ct := range []string{strings.Repeat("a", 129), "text/\x01x", "text/\xe9", ""} {
		h.up.SetReply(gatewaytest.HTTPReply(200, []byte("[]"), [2]string{"Content-Type", ct}))
		r := h.get("/Sessions")
		if r.Status != 200 || strings.Join(r.Names(), ",") != "Content-Length,Cache-Control,Connection" {
			t.Errorf("%q: %+v", ct, r)
		}
	}
	h.up.SetReply(gatewaytest.HTTPReply(200, []byte("[]"), [2]string{"Content-Type", strings.Repeat("a", 128)}))
	if ct, _ := h.get("/Sessions").Header("Content-Type"); ct != strings.Repeat("a", 128) {
		t.Errorf("%q", ct)
	}
	h.up.SetReply([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]"))
	if r := h.get("/Sessions"); strings.Join(r.Names(), ",") != "Content-Length,Cache-Control,Connection" {
		t.Errorf("absent: %q", r.Names())
	}
}

func TestUpstream204(t *testing.T) {
	h := start(t, setup{})
	h.up.SetReply([]byte("HTTP/1.1 204 No Content\r\n\r\n"))
	r := h.get("/System/Ping")
	if r.Status != 204 || len(r.Body) != 0 || !bytes.HasPrefix(r.Raw, []byte("HTTP/1.0 204 No Content\r\n")) {
		t.Errorf("%q", r.Raw)
	}
}

func TestUpstreamStatuses(t *testing.T) {
	h := start(t, setup{timeout: 0.5})
	for _, c := range []struct {
		reply  []byte
		status int
	}{
		{gatewaytest.HTTPReply(302, nil, [2]string{"Location", "http://elsewhere/"}), 302},
		{gatewaytest.HTTPReply(500, []byte("SECRET-UPSTREAM-DETAIL")), 500},
	} {
		h.up.Clear()
		h.up.SetReply(c.reply)
		r := h.get("/Sessions")
		h.assertStatus(r, 502, "upstream_status")
		h.assertErrorBody(r, "bad_gateway")
		if bytes.Contains(r.Body, []byte("SECRET")) || jsonNumber(h.last()["upstream_status"]) != c.status || len(h.up.Requests()) != 1 {
			t.Errorf("%v", h.last())
		}
	}
}

func TestFailedForwardSlot(t *testing.T) {
	h := start(t, setup{timeout: 0.5})
	h.up.SetReply(gatewaytest.HTTPReply(500, []byte("x")))
	for i := 0; i < 10; i++ {
		h.assertStatus(h.get("/Sessions"), 502, "upstream_status")
	}
	h.up.SetReply([]byte("garbage\r\n\r\n"))
	for i := 0; i < 10; i++ {
		h.assertStatus(h.get("/Sessions"), 502, "upstream_error")
	}
	h.up.SetDelay(700 * time.Millisecond)
	for i := 0; i < 9; i++ {
		h.assertStatus(h.get("/Sessions"), 504, "upstream_timeout")
	}
	h.up.SetDelay(0)
	h.up.SetReply(gatewaytest.HTTPReply(200, []byte("[]")))
	h.assertStatus(h.get("/Sessions"), 200, "")
}

func TestReplySizeLimit(t *testing.T) {
	h := start(t, setup{timeout: 2})
	body := bytes.Repeat([]byte("x"), gateway.MaxUpstreamBody)
	h.up.SetReply(gatewaytest.HTTPReply(200, body))
	if r := h.get("/Sessions"); r.Status != 200 || !bytes.Equal(r.Body, body) {
		t.Fatalf("%d %d", r.Status, len(r.Body))
	}
	h.up.SetReply(gatewaytest.HTTPReply(200, append(body, 'x')))
	h.assertStatus(h.get("/Sessions"), 502, "upstream_too_large")
}

func TestSlowClient(t *testing.T) {
	h := start(t, setup{clientTimeout: 500 * time.Millisecond, timeout: 5})
	slow := connect(t, h.port)
	slow.Write([]byte("GET /Sessions HTTP/1.1\r\nHost: " + hostHeader + "\r\nAuthorization: Exem"))
	started := time.Now()
	h.assertStatus(h.get("/Sessions"), 200, "")
	if got := gatewaytest.ReadToEOF(slow); len(got) != 0 {
		t.Errorf("%q", got)
	}
	if el := time.Since(started); el < 300*time.Millisecond || el > 3*time.Second {
		t.Errorf("cut after %v", el)
	}
	if !waitFor(func() bool { return countReason(h.logs(), "client_timeout") == 1 }) {
		t.Errorf("%v", reasons(h.logs()))
	}
}

func TestInFlightCap(t *testing.T) {
	h := start(t, setup{timeout: 5})
	h.up.Hold()
	var wg sync.WaitGroup
	results := make(chan int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- h.get("/Sessions").Status
		}()
	}
	if !h.up.WaitFor(8) {
		t.Fatal("upstream never saw 8")
	}
	r := h.get("/Sessions")
	h.assertStatus(r, 503, "busy")
	h.assertErrorBody(r, "busy")
	if h.last()["consumer"] != "consumer" {
		t.Errorf("%v", h.last())
	}
	h.assertStatus(h.get("/Auth/Keys"), 403, "deny:GET /Auth/**")
	h.assertStatus(h.getAs("", "GET", "/Sessions"), 401, "no_token")
	h.up.Release()
	wg.Wait()
	close(results)
	for s := range results {
		if s != 200 {
			t.Errorf("%d", s)
		}
	}
	h.assertStatus(h.get("/Sessions"), 200, "")
}
