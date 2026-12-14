package gateway_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/jamesearl/sigillite/gatewaytest"
)

const submitShape = `{"type":"object","members":{
  "kind":{"required":true,"shape":{"type":"string","max_bytes":8,"enum":["one","many"]}},
  "note":{"required":false,"shape":{"type":"string","max_bytes":8192}},
  "entries":{"required":false,"shape":{"type":"array","max_items":4,"items":{"type":"object","members":{
    "name":{"required":true,"shape":{"type":"string","max_bytes":16}},
    "count":{"required":false,"shape":{"type":"integer","min":0,"max":99}}}}}}}}`

func shapeProfile(edit func(routes map[string]any)) []byte {
	var s any
	if err := json.Unmarshal([]byte(submitShape), &s); err != nil {
		panic(err)
	}
	routes := map[string]any{
		"submit": map[string]any{"method": "POST", "path": "/submit", "body": map[string]any{"json_shape": s}},
		"small":  map[string]any{"method": "POST", "path": "/submit/small", "body": map[string]any{"json_shape": s, "max_bytes": 64}},
		"status": map[string]any{"method": "GET", "path": "/status"},
		"check":  map[string]any{"method": "GET", "path": "/check", "body": map[string]any{"json_shape": map[string]any{"type": "object", "members": map[string]any{}}}},
	}
	if edit != nil {
		edit(routes)
	}
	b, err := json.Marshal(map[string]any{
		"name": "example-submit-1", "path_case": "sensitive", "key_pattern": "[A-Za-z0-9]{16,128}",
		"inbound": map[string]any{"form": "header", "header": "X-Example-Key"}, "refuse": map[string]any{"headers": []any{}, "query": []any{"key"}},
		"outbound": map[string]any{"form": "header", "header": "X-Example-Key", "template": "{key}"},
		"deny":     []any{"GET /submit", "DELETE /submit/**"}, "routes": routes,
	})
	if err != nil {
		panic(err)
	}
	return b
}

func startShape(t *testing.T, edit func(map[string]any)) *forms {
	t.Helper()
	return startForms(t, shapeProfile(edit), []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: []string{"submit", "small", "status", "check"}}},
		upstreamKey, "", nil)
}

const submitBody = `{"entries":[{"count":7,"name":"Ané \"x\""}],"kind":"one"}`

func TestShapeRoute(t *testing.T) {
	f := startShape(t, nil)
	f.up.SetReply(gatewaytest.HTTPReply(200, []byte(`{"status":"ok"}`)))
	for _, c := range []struct{ ctype, body string }{
		{"application/json", submitBody},
		{"application/json; charset=utf-8", " {\n\t\"kind\" : \"one\" ,\r\n \"entries\" : [ { \"name\" : \"An\\u00e9 \\\"x\\\"\" , \"count\" : 7 } ] }\n"},
	} {
		r := f.raw(post("/submit", c.ctype, c.body))
		last := f.expect(r, 200, nil)
		if string(r.Body) != `{"status":"ok"}` {
			t.Errorf("%q", r.Body)
		}
		assertFields(t, last)
		if last["method"] != "POST" || last["path"] != "/submit" || last["key"] != "consumer/upstream#1" || last["decision"] != "allow" ||
			jsonNumber(last["upstream_status"]) != 200 || last["upstream_key"] != "current" || jsonNumber(last["bytes"]) != len(`{"status":"ok"}`) {
			t.Errorf("%v", last)
		}
		f.forwarded(f.forwardedPost("/submit", upstreamKey, submitBody))
	}
	full := `{"kind":"one","note":"` + strings.Repeat("a", 8192-len(`{"kind":"one","note":""}`)) + `"}`
	f.expect(f.raw(post("/submit", "application/json", full)), 200, nil)
	f.forwarded(f.forwardedPost("/submit", upstreamKey, full))
	f.logOmits(consumerKey, upstreamKey)
}

// no body value reaches the log, accepted or refused; the test first checks that the capture holds the request
// and the detector finds the value
func TestShapeLogHidesBody(t *testing.T) {
	const canary = "Zq8canaryWv3value"
	f := startShape(t, nil)
	for _, body := range []string{
		`{"kind":"one","note":"` + canary + `"}`,
		`{"kind":"one","entries":[{"name":"` + canary[:16] + `"}],"note":"` + canary + `"}`,
		`{"kind":"one","` + canary + `":1}`,
		`{"kind":"` + canary[:8] + `","note":"` + canary + `"}`,
		`{"kind":"one","note":"` + canary + `"`,
	} {
		f.raw(post("/submit", "application/json", body))
	}
	text := f.s.Out.String()
	if n := strings.Count(text, `"path":"/submit"`); n != 5 {
		t.Fatalf("the capture holds %d of the 5 requests", n)
	}
	if len(pieces(canary, text+canary)) == 0 {
		t.Fatal("the detector misses the value")
	}
	if p := pieces(canary, text); len(p) != 0 {
		t.Errorf("%v", p)
	}
}

func TestShapeGETRoute(t *testing.T) {
	f := startShape(t, func(routes map[string]any) { routes["check"].(map[string]any)["answers"] = answers() })
	f.up.SetReply(gatewaytest.HTTPReply(200, []byte(`{"valid":true}`)))
	r := f.raw(bodyRequest("GET", "/check", consumerKey, " {\n}\n"))
	if last := f.expect(r, 200, nil); last["method"] != "GET" || last["path"] != "/check" || string(r.Body) != `{"valid":true}` {
		t.Errorf("%v %q", last, r.Body)
	}
	f.forwarded("GET /check HTTP/1.1\r\n" + fmt.Sprintf("Host: 127.0.0.1:%d\r\n", f.up.Port()) + "X-Example-Key: " + upstreamKey + "\r\n" +
		"Accept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\nContent-Type: application/json\r\n" +
		"Content-Length: 2\r\n\r\n{}")
	f.expectAnswerAs(f.raw(bodyRequest("GET", "/check", consumerKey, `{"kind":"ping"}`)), "consumer", "GET", "/check", "ping", okReply)
	f.expect(f.raw(bodyRequest("GET", "/check", consumerKey, `{"a":1}`)), 403, "body_keys")
	f.expect(f.send("/check", [2]string{"X-Example-Key", consumerKey}), 400, "body_length")
	f.forwarded()
}
