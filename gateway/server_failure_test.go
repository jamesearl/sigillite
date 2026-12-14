package gateway_test

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gatewaytest"
)

func failureProfile(mode string) []byte {
	p := map[string]any{
		"name": "example-failure-1", "path_case": "sensitive", "key_pattern": "[A-Za-z0-9]{16,128}",
		"inbound": map[string]any{"form": "header", "header": "X-Example-Key"}, "refuse": map[string]any{"headers": []any{}, "query": []any{"key"}},
		"outbound": map[string]any{"form": "header", "header": "X-Example-Key", "template": "{key}"},
		"deny":     []any{"GET /secret/**"},
		"routes": map[string]any{
			"status": map[string]any{"method": "GET", "path": "/status"},
			"proj":   map[string]any{"method": "GET", "path": "/proj", "response": map[string]any{"json_project": []any{"a"}}},
			"submit": map[string]any{"method": "POST", "path": "/submit", "body": map[string]any{"json_shape": map[string]any{
				"type": "object", "members": map[string]any{"kind": map[string]any{"required": true, "shape": map[string]any{"type": "string", "max_bytes": 8}}}}}},
		},
	}
	if mode != "" {
		p["upstream_failure"] = mode
	}
	b, err := json.Marshal(p)
	if err != nil {
		panic(err)
	}
	return b
}

func startFailure(t *testing.T, mode string, fields map[string]any) *forms {
	t.Helper()
	if fields == nil {
		fields = map[string]any{"timeout_s": 1}
	}
	return startForms(t, failureProfile(mode), []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: []string{"status", "proj", "submit"}}},
		upstreamKey, "", fields)
}

// ending is how a client saw the gateway end its connection: the bytes it got, and whether the end was an EOF,
// a reset or the read deadline
type ending struct {
	data []byte
	end  string
	took time.Duration
}

func exchange(t *testing.T, port int, req []byte) ending {
	t.Helper()
	c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(port), gatewaytest.Step)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	c.Write(req)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var data []byte
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		data = append(data, buf[:n]...)
		var ne net.Error
		switch {
		case err == nil:
			continue
		case errors.Is(err, io.EOF):
			return ending{data, "eof", time.Since(start)}
		case errors.Is(err, syscall.ECONNRESET):
			return ending{data, "reset", time.Since(start)}
		case errors.As(err, &ne) && ne.Timeout():
			return ending{data, "timeout", time.Since(start)}
		default:
			return ending{data, err.Error(), time.Since(start)}
		}
	}
}

func getWithKey(target string) []byte {
	return gatewaytest.Request(target, "GET", "HTTP/1.1", [][2]string{{"Host", hostHeader}, {"X-Example-Key", consumerKey}}, nil)
}

func errorReply(status int) string {
	body := map[int]string{502: `{"error":"bad_gateway"}`, 503: `{"error":"busy"}`, 504: `{"error":"timeout"}`}[status]
	return "HTTP/1.0 " + strconv.Itoa(status) + " " + http.StatusText(status) + "\r\nContent-Type: application/json\r\nContent-Length: " +
		strconv.Itoa(len(body)) + "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n" + body
}

var failureKinds = []struct {
	name     string
	setup    func(f *forms)
	target   string
	status   int
	reason   string
	upstream any
}{
	{"unreachable", func(f *forms) { f.up.Close() }, "/status", 502, "upstream_error", nil},
	{"timeout", func(f *forms) { f.up.SetDelay(1500 * time.Millisecond) }, "/status", 504, "upstream_timeout", nil},
	{"auth", func(f *forms) { f.up.SetReply(gatewaytest.HTTPReply(401, nil)) }, "/status", 502, "upstream_auth", 401.0},
	{"invalid", func(f *forms) {
		f.up.SetHandler(func(c net.Conn) { c.Write([]byte("not http at all\r\n\r\n")); c.Close() })
	}, "/status", 502, "upstream_error", nil},
	{"encoding", func(f *forms) {
		f.up.SetReply(gatewaytest.HTTPReply(200, []byte("x"), [2]string{"Content-Type", "application/json"}, [2]string{"Content-Encoding", "gzip"}))
	}, "/status", 502, "upstream_encoding", 200.0},
	{"oversized", func(f *forms) { f.up.SetReply(gatewaytest.HTTPReply(200, []byte(strings.Repeat("a", 1<<20+1)))) }, "/status", 502, "upstream_too_large", 200.0},
	{"projection type", func(f *forms) { f.up.SetReply(gatewaytest.HTTPReply(200, []byte(`[1]`))) }, "/proj", 502, "projection_type", 200.0},
	{"projection media", func(f *forms) {
		f.up.SetReply(gatewaytest.HTTPReply(200, []byte(`{"a":1}`), [2]string{"Content-Type", "text/plain"}))
	}, "/proj", 502, "projection_content_type", 200.0},
}

func TestUpstreamFailureReply(t *testing.T) {
	for _, k := range failureKinds {
		f := startFailure(t, "", nil)
		k.setup(f)
		e := exchange(t, f.port, getWithKey(k.target))
		if string(e.data) != errorReply(k.status) || e.end != "eof" {
			t.Errorf("%q: %q %s", k.name, e.data, e.end)
		}
		if last := f.s.LastLog(); jsonNumber(last["status"]) != k.status || last["reason"] != k.reason || last["decision"] != "error" ||
			last["upstream_status"] != k.upstream {
			t.Errorf("%q: %v", k.name, last)
		}
	}
}

func TestUpstreamFailureClose(t *testing.T) {
	for _, k := range failureKinds {
		f := startFailure(t, "close", nil)
		k.setup(f)
		e := exchange(t, f.port, getWithKey(k.target))
		if len(e.data) != 0 || (e.end != "eof" && e.end != "reset") || e.took > 4*time.Second {
			t.Errorf("%q: %q %s after %v", k.name, e.data, e.end, e.took)
		}
		last := f.s.LastLog()
		assertFields(t, last)
		if jsonNumber(last["status"]) != 0 || last["reason"] != k.reason || last["decision"] != "error" || last["upstream_status"] != k.upstream ||
			last["key"] != "consumer/upstream#1" || jsonNumber(last["bytes"]) != 0 {
			t.Errorf("%q: %v", k.name, last)
		}
	}
}

func TestUpstreamFailureBusy(t *testing.T) {
	for _, mode := range []string{"reply", "close"} {
		f := startFailure(t, mode, map[string]any{"timeout_s": 2, "in_flight": 1})
		f.up.Hold()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			exchange(t, f.port, getWithKey("/status"))
		}()
		if !f.up.WaitFor(1) {
			t.Fatal("the first request never reached the upstream")
		}
		e := exchange(t, f.port, getWithKey("/status"))
		f.up.Release()
		wg.Wait()
		want := errorReply(503)
		if mode == "close" {
			want = ""
		}
		if string(e.data) != want || e.end != "eof" {
			t.Errorf("%s: %q %s", mode, e.data, e.end)
		}
		var busy map[string]any
		for _, l := range f.s.Logs() {
			if l["reason"] == "busy" {
				busy = l
			}
		}
		if busy == nil || (mode == "close") != (jsonNumber(busy["status"]) == 0) {
			t.Errorf("%s: %v", mode, busy)
		}
	}
}

func TestCloseModeReplies(t *testing.T) {
	reqs := []struct {
		name   string
		req    []byte
		status int
	}{
		{"no key", gatewaytest.Request("/status", "GET", "HTTP/1.1", [][2]string{{"Host", hostHeader}}, nil), 401},
		{"no rule", getWithKey("/nowhere"), 403},
		{"body keys", post("/submit", "application/json", `{"other":1}`), 403},
		{"method", gatewaytest.Request("/status", "BREW", "HTTP/1.1", [][2]string{{"Host", hostHeader}, {"X-Example-Key", consumerKey}}, nil), 501},
	}
	answers := map[string]string{}
	for _, mode := range []string{"reply", "close"} {
		f := startFailure(t, mode, nil)
		for _, r := range reqs {
			e := exchange(t, f.port, r.req)
			if got := gatewaytest.ParseResponse(e.data); got.Status != r.status {
				t.Errorf("%s %s: %q", mode, r.name, e.data)
			}
			if mode == "reply" {
				answers[r.name] = string(e.data)
			} else if string(e.data) != answers[r.name] {
				t.Errorf("%s: %q under close, %q under reply", r.name, e.data, answers[r.name])
			}
		}
		f.up.SetReply(gatewaytest.HTTPReply(500, []byte(`{"code":500,"error":"x"}`)))
		e := exchange(t, f.port, getWithKey("/status"))
		if string(e.data) != errorReply(502) {
			t.Errorf("%s: %q", mode, e.data)
		}
		if last := f.s.LastLog(); last["reason"] != "upstream_status" || jsonNumber(last["upstream_status"]) != 500 || jsonNumber(last["status"]) != 502 {
			t.Errorf("%s: %v", mode, last)
		}
		f.up.SetReply(gatewaytest.HTTPReply(200, []byte(`{"ok":true}`)))
		if r := gatewaytest.ParseResponse(exchange(t, f.port, getWithKey("/status")).data); r.Status != 200 || string(r.Body) != `{"ok":true}` {
			t.Errorf("%s: %+v", mode, r)
		}
	}
}

func TestUpstreamFailureAfterRetry(t *testing.T) {
	f := startForms(t, failureProfile("close"), []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: []string{"status"}}},
		upstreamKey, previousKey, nil)
	f.up.SetReply(gatewaytest.HTTPReply(401, nil))
	e := exchange(t, f.port, getWithKey("/status"))
	if len(e.data) != 0 || e.end != "eof" {
		t.Errorf("%q %s", e.data, e.end)
	}
	last := f.s.LastLog()
	if jsonNumber(last["status"]) != 0 || last["reason"] != "upstream_auth" || last["upstream_retry"] == nil || jsonNumber(last["upstream_status"]) != 401 {
		t.Errorf("%v", last)
	}
	f.forwarded(f.head("/status", "X-Example-Key: "+upstreamKey), f.head("/status", "X-Example-Key: "+previousKey))
}
