package gateway_test

import (
	"encoding/json"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gatewaytest"
	"github.com/jamesearl/sigillite/logline"
)

// in the test answers, ping and its later twin both take kind ping, so the first in the list replies; gone
// replies a 4xx with no Content-Type and no body
const answersJSON = `[
  {"name":"ping","when":{"json_shape":{"type":"object","members":{
    "kind":{"required":true,"shape":{"type":"string","max_bytes":8,"enum":["ping"]}},
    "note":{"required":false,"shape":{"type":"string","max_bytes":64}}}}},
   "reply":{"status":200,"content_type":"application/json","body":"{\"status\": \"ok\"}"}},
  {"name":"later","when":{"json_shape":{"type":"object","members":{
    "kind":{"required":true,"shape":{"type":"string","max_bytes":8,"enum":["ping","later"]}}}}},
   "reply":{"status":202,"content_type":"text/plain; charset=utf-8","body":"later\n"}},
  {"name":"gone","when":{"json_shape":{"type":"object","members":{
    "kind":{"required":true,"shape":{"type":"string","max_bytes":8,"enum":["gone"]}}}}},
   "reply":{"status":410,"body":""}},
  {"name":"odd","when":{"json_shape":{"type":"object","members":{
    "kind":{"required":true,"shape":{"type":"string","max_bytes":8,"enum":["odd"]}}}}},
   "reply":{"status":499,"content_type":"text/plain","body":"x"}}]`

const (
	okReply   = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: 16\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{\"status\": \"ok\"}"
	goneReply = "HTTP/1.0 410 Gone\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
)

func answersFrom(text string) []any {
	var as []any
	if err := json.Unmarshal([]byte(text), &as); err != nil {
		panic(err)
	}
	return as
}

func answers() []any { return answersFrom(answersJSON) }

func bodyRequest(method, target, key, body string) []byte {
	hs := [][2]string{{"Host", hostHeader}}
	if key != "" {
		hs = append(hs, [2]string{"X-Example-Key", key})
	}
	hs = append(hs, [2]string{"Content-Type", "application/json"}, [2]string{"Content-Length", strconv.Itoa(len(body))})
	return gatewaytest.Request(target, method, "HTTP/1.1", hs, []byte(body))
}

func withAnswers(routes map[string]any) {
	routes["submit"].(map[string]any)["answers"] = answers()
	routes["small"].(map[string]any)["answers"] = answers()
}

func startAnswers(t *testing.T, fields map[string]any) *forms {
	t.Helper()
	return startForms(t, shapeProfile(withAnswers), []gatewaytest.Grant{
		{Consumer: "consumer", Key: consumerKey, Routes: []string{"submit", "small", "status", "check"}},
		{Consumer: "other", Key: otherKey, Routes: []string{"small", "status"}}}, upstreamKey, "", fields)
}

func (f *forms) expectAnswer(r gatewaytest.Response, name, raw, path string) {
	f.t.Helper()
	f.expectAnswerAs(r, "consumer", "POST", path, name, raw)
}

func (f *forms) expectAnswerAs(r gatewaytest.Response, consumer, method, path, name, raw string) {
	f.t.Helper()
	if string(r.Raw) != raw {
		f.t.Errorf("%q, want %q", r.Raw, raw)
	}
	last := f.s.LastLog()
	assertFields(f.t, last)
	status := jsonNumber(last["status"])
	if last["decision"] != "answer" || last["reason"] != "answer:"+name || status != r.Status || last["consumer"] != consumer ||
		last["key"] != consumer+"/upstream#1" || last["method"] != method || last["path"] != path || last["upstream_status"] != nil ||
		last["upstream_key"] != nil || last["upstream_retry"] != nil || jsonNumber(last["bytes"]) != len(r.Body) {
		f.t.Errorf("%v", last)
	}
	f.forwarded()
}

func TestAnswer(t *testing.T) {
	f := startAnswers(t, nil)
	for _, c := range []struct{ path, body, name, raw string }{
		{"/submit", ` {"note":"x", "kind" : "ping"} `, "ping", okReply},
		{"/submit/small", `{"kind":"ping"}`, "ping", okReply},
		{"/submit", `{"kind":"later"}`, "later", "HTTP/1.0 202 Accepted\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 6\r\nCache-Control: no-store\r\nConnection: close\r\n\r\nlater\n"},
		{"/submit", `{"kind":"gone"}`, "gone", goneReply},
		{"/submit", `{"kind":"odd"}`, "odd", "HTTP/1.0 499 \r\nContent-Type: text/plain\r\nContent-Length: 1\r\nCache-Control: no-store\r\nConnection: close\r\n\r\nx"},
	} {
		f.expectAnswer(f.raw(post(c.path, "application/json", c.body)), c.name, c.raw, c.path)
	}
}

// a body the route's own shape takes is forwarded, even when an answer would take it too
func TestAnswerAfterRoute(t *testing.T) {
	f := startShape(t, func(routes map[string]any) {
		routes["submit"].(map[string]any)["answers"] = answersFrom(strings.Replace(answersJSON, `"enum":["ping"]`, `"enum":["one","ping"]`, 1))
	})
	f.up.SetReply(gatewaytest.HTTPReply(200, []byte(`{"from":"upstream"}`)))
	r := f.raw(post("/submit", "application/json", `{"kind":"one"}`))
	last := f.expect(r, 200, nil)
	if string(r.Body) != `{"from":"upstream"}` || last["decision"] != "allow" || jsonNumber(last["upstream_status"]) != 200 {
		t.Errorf("%q %v", r.Body, last)
	}
	f.forwarded(f.forwardedPost("/submit", upstreamKey, `{"kind":"one"}`))
	f.expectAnswer(f.raw(post("/submit", "application/json", `{"kind":"ping"}`)), "ping", okReply, "/submit")
}

func TestAnswerNoMatch(t *testing.T) {
	f := startAnswers(t, nil)
	for _, c := range []struct {
		body   string
		status int
		reason string
	}{
		{`{"kind":"two"}`, 403, "body_value"},
		{`{"kind":"ping","extra":1}`, 403, "body_keys"},
		{`{"kind":"gone","note":"x"}`, 403, "body_value"},
		{`{"kind":1}`, 400, "body_type"},
	} {
		last := f.expect(f.raw(post("/submit", "application/json", c.body)), c.status, c.reason)
		if last["decision"] == "answer" || last["upstream_status"] != nil {
			t.Errorf("%s: %v", c.body, last)
		}
		f.forwarded()
	}
}

func TestNoAnswerBeforeMatch(t *testing.T) {
	f := startAnswers(t, nil)
	for _, c := range []struct {
		target, ctype, body string
		status              int
		reason              string
	}{
		{"/submit/small", "application/json", padded(`{"kind":"ping"}`, 65), 400, "body_too_large"},
		{"/submit", "text/plain", `{"kind":"ping"}`, 400, "body_content_type"},
		{"/submit", "application/json", `{"kind":"ping"} {}`, 400, "body_trailing_data"},
		{"/submit", "application/json", `{"kind":"ping","kind":"ping"}`, 400, "body_duplicate_key"},
	} {
		last := f.expect(f.raw(post(c.target, c.ctype, c.body)), c.status, c.reason)
		if last["decision"] == "answer" {
			t.Errorf("%q: %v", c.body, last)
		}
		f.forwarded()
	}
	ping := `{"kind":"ping"}`
	chunked := gatewaytest.Request("/submit", "POST", "HTTP/1.1", graphHead([2]string{"Transfer-Encoding", "chunked"}), []byte("f\r\n"+ping+"\r\n0\r\n\r\n"))
	f.expect(f.raw(chunked), 400, "body_framing")
	f.forwarded()
	f.expectAnswer(f.raw(post("/submit/small", "application/json", padded(ping, 64))), "ping", okReply, "/submit/small")
}

func TestAnswerTypeRefusal(t *testing.T) {
	f := startShape(t, func(routes map[string]any) {
		routes["submit"].(map[string]any)["answers"] = answersFrom(`[{"name":"count","when":{"json_shape":{"type":"object","members":{
		  "kind":{"required":true,"shape":{"type":"integer","min":0,"max":9}}}}},
		  "reply":{"status":200,"content_type":"text/plain","body":"count"}}]`)
	})
	f.expect(f.raw(post("/submit", "application/json", `{"kind":"x"}`)), 403, "body_value")
	f.forwarded()
	f.expectAnswer(f.raw(post("/submit", "application/json", `{"kind":1}`)), "count",
		"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nCache-Control: no-store\r\nConnection: close\r\n\r\ncount", "/submit")
}

// an answer the client never takes is logged with the write's reason, whatever its status, and stays an answer
func TestAnswerShortWrite(t *testing.T) {
	f := startAnswers(t, nil)
	for i, c := range []struct {
		body   string
		status int
	}{{`{"kind":"ping"}`, 200}, {`{"kind":"gone"}`, 410}} {
		conn := gatewaytest.Connect(t, f.port)
		// corked, the request leaves with the close, so the client is gone before the gateway reads it
		raw, err := conn.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		raw.Control(func(fd uintptr) { err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CORK, 1) })
		if err != nil {
			t.Fatal(err)
		}
		conn.Write(post("/submit", "application/json", c.body))
		conn.Close()
		logs := f.s.WaitLogs(i+1, 3*time.Second)
		if len(logs) != i+1 {
			t.Fatalf("%v", logs)
		}
		last := logs[i]
		if last["decision"] != "answer" || last["reason"] != "client_write_error" || jsonNumber(last["status"]) != c.status ||
			last["consumer"] != "consumer" || jsonNumber(last["bytes"]) != 0 {
			t.Errorf("%s: %v", c.body, last)
		}
	}
	f.forwarded()
}

// a body cut short is never answered, even when the bytes that came are a body an answer takes
func TestAnswerShortBody(t *testing.T) {
	f := startAnswers(t, nil)
	data := post("/submit", "application/json", padded(`{"kind":"ping"}`, 100))
	c := gatewaytest.Connect(t, f.port)
	c.Write(data[:len(data)-85])
	if _, ok := gatewaytest.WaitClosed(c, 4*time.Second); !ok {
		t.Fatal("never closed")
	}
	logs := f.s.WaitLogs(1, time.Second)
	if len(logs) != 1 || logs[0]["reason"] != "body_timeout" || logs[0]["decision"] != "error" || logs[0]["status"] != nil {
		t.Errorf("%v", logs)
	}
	f.forwarded()
}

func TestAnswerAfterKeyGrantRoute(t *testing.T) {
	f := startAnswers(t, nil)
	body := `{"kind":"ping"}`
	f.expect(f.raw(bodyRequest("POST", "/submit", "", body)), 401, "no_token")
	f.expect(f.raw(bodyRequest("POST", "/submit", strings.Repeat("0", 64), body)), 401, "unknown_token")
	if last := f.expect(f.raw(bodyRequest("POST", "/submit", otherKey, body)), 403, "no_rule"); last["consumer"] != "other" {
		t.Errorf("%v", last)
	}
	f.expectAnswerAs(f.raw(bodyRequest("POST", "/submit/small", otherKey, body)), "other", "POST", "/submit/small", "ping", okReply)
	f.expect(f.raw(post("/submit?x=1", "application/json", body)), 403, "query")
	f.forwarded()
}

func TestAnswerWithoutUpstream(t *testing.T) {
	profile := editJSON(t, shapeProfile(withAnswers), func(p map[string]any) { p["upstream_failure"] = "close" })
	f := startForms(t, profile, []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey,
		Routes: []string{"submit", "small"}}}, upstreamKey, "", map[string]any{"timeout_s": 2, "in_flight": 1})
	f.up.Hold()
	done := make(chan gatewaytest.Response, 1)
	go func() { done <- gatewaytest.Send(t, f.port, post("/submit", "application/json", `{"kind":"one"}`)) }()
	if !f.up.WaitFor(1) {
		t.Fatal("the forwarded body never reached the upstream")
	}
	if r := f.raw(post("/submit", "application/json", `{"kind":"ping"}`)); string(r.Raw) != okReply || f.s.LastLog()["decision"] != "answer" {
		t.Errorf("slot held: %q %v", r.Raw, f.s.LastLog())
	}
	f.up.Release()
	<-done
	f.up.Clear()
	f.up.Close()
	if r := f.raw(post("/submit", "application/json", `{"kind":"one"}`)); r.Status == 200 {
		t.Fatalf("the upstream still answers: %d", r.Status)
	}
	if r := f.raw(post("/submit", "application/json", `{"kind":"ping"}`)); string(r.Raw) != okReply || f.s.LastLog()["decision"] != "answer" {
		t.Errorf("upstream down: %q %v", r.Raw, f.s.LastLog())
	}
}

func TestAnswerLogHidesBody(t *testing.T) {
	f := startAnswers(t, nil)
	secret := "note-value-0123"
	if logline.NewScrubber(nil).Text(secret) != secret {
		t.Fatal("the scrubber redacts the test value")
	}
	f.expectAnswer(f.raw(post("/submit", "application/json", `{"kind":"ping","note":"`+secret+`"}`)), "ping", okReply, "/submit")
	f.logOmits(secret, consumerKey, upstreamKey)
}
