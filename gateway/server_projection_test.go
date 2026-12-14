package gateway_test

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
	"github.com/jamesearl/sigillite/projection"
)

var listProfileJSON = `{
  "name": "example-list-1",
  "path_case": "sensitive",
  "key_pattern": "[A-Za-z0-9]{16,128}",
  "inbound": {"form": "header", "header": "X-Example-Key"},
  "refuse": {"headers": [], "query": ["key"]},
  "outbound": {"form": "header", "header": "X-Example-Key", "template": "{key}"},
  "deny": ["GET /api/secrets/**"],
  "routes": {
    "widgets": {"method": "GET", "path": "/api/widgets", "query": {"limit": {"re": "[0-9]{1,3}", "required": false}},
                "response": {"json_project": ["[].id", "[].name", "[].size", "[].tags"]}},
    "widgets-raw": {"method": "GET", "path": "/api/widgets/raw"},
    "panel": {"method": "GET", "path": "/api/panel", "response": {"json_project": ["summary.count", "summary.label", "version"]}},
    "wide": {"method": "GET", "path": "/api/wide", "response": {"json_project": [` + widePaths() + `]}}
  }
}`

// widePaths are 16 kept paths of 30-character names: missing together they are over 256 bytes of reason
func widePaths() string {
	var out []string
	for i := 0; i < 16; i++ {
		out = append(out, fmt.Sprintf(`"[].%s%02d"`, strings.Repeat("w", 28), i))
	}
	return strings.Join(out, ",")
}

const listCanary = "CANARY-passkey-0b9e4d"

var widgetList = "[\n  {\n    \"id\": 1,\n    \"name\": \"<b>one</b> & more\",\n    \"token\": \"" + listCanary + "\",\n" +
	"    \"link\": \"https://tracker.test/announce?passkey=" + listCanary + "\",\n    \"size\": 12345678901234567890,\n" +
	"    \"tags\": [ \"a\", 2.50 ]\n  },\n  {\n    \"id\": 2,\n    \"name\": \"two\",\n    \"token\": \"" + listCanary + "\",\n" +
	"    \"size\": 1.0e3,\n    \"tags\": [ ]\n  }\n]"

const widgetProjected = `[{"id":1,"name":"<b>one</b> & more","size":12345678901234567890,"tags":["a",2.50]},` +
	`{"id":2,"name":"two","size":1.0e3,"tags":[]}]`

func startList(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, up: gatewaytest.NewUpstream(t), clock: &clock{}}
	h.inst = gatewaytest.Build(t, gatewaytest.Spec{Profile: []byte(listProfileJSON), UpstreamKey: upstreamKey,
		UpstreamPort: h.up.Port(), Grants: []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey,
			Routes: []string{"widgets", "widgets-raw", "panel", "wide"}}}, Edit: func(cfg map[string]any) {
			cfg["upstreams"].([]any)[0].(map[string]any)["timeout_s"] = 2
		}})
	h.s = gatewaytest.Start(t, h.inst, gateway.Options{Clock: h.clock.get, ClientTimeout: 2 * time.Second})
	h.port = h.s.Port("upstream")
	return h
}

func (h *harness) list(target string) gatewaytest.Response {
	return h.send(gatewaytest.Request(target, "GET", "HTTP/1.1", [][2]string{{"Host", hostHeader},
		{"X-Example-Key", consumerKey}}, nil))
}

func jsonReply(body string, headers ...[2]string) []byte {
	if len(headers) == 0 {
		headers = [][2]string{{"Content-Type", "application/json; charset=utf-8"}}
	}
	return gatewaytest.HTTPReply(200, []byte(body), headers...)
}

func TestProjection(t *testing.T) {
	h := startList(t)
	h.up.SetReply(jsonReply(widgetList, [2]string{"Content-Type", "application/json; charset=utf-8"},
		[2]string{"Set-Cookie", "s=" + listCanary}, [2]string{"X-Secret", listCanary}))
	r := h.list("/api/widgets?limit=10")
	if r.Status != 200 || string(r.Body) != widgetProjected {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if bytes.Contains(r.Raw, []byte("CANARY")) || bytes.Contains(r.Raw, []byte("passkey")) {
		t.Errorf("leak: %q", r.Raw)
	}
	want := [][2]string{{"Content-Type", "application/json"}, {"Content-Length", strconv.Itoa(len(widgetProjected))},
		{"Cache-Control", "no-store"}, {"Connection", "close"}}
	if fmt.Sprint(r.Headers) != fmt.Sprint(want) {
		t.Errorf("%q", r.Headers)
	}
	l := h.last()
	assertFields(t, l)
	if l["decision"] != "allow" || l["reason"] != nil || jsonNumber(l["status"]) != 200 || jsonNumber(l["upstream_status"]) != 200 ||
		jsonNumber(l["bytes"]) != len(widgetProjected) {
		t.Errorf("%v", l)
	}
	if got := requestLines(h.up.Requests()); len(got) != 1 || got[0] != "GET /api/widgets?limit=10 HTTP/1.1" {
		t.Errorf("%q", got)
	}
}

func TestProjectionOff(t *testing.T) {
	h := startList(t)
	h.up.SetReply(jsonReply(widgetList))
	r := h.list("/api/widgets/raw")
	if r.Status != 200 || string(r.Body) != widgetList || !bytes.Contains(r.Body, []byte(listCanary)) {
		t.Errorf("%d %s", r.Status, r.Body)
	}
	if ct, _ := r.Header("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("%q", ct)
	}
	h.up.SetReply(gatewaytest.HTTPReply(200, []byte("not json "+listCanary), [2]string{"Content-Type", "text/plain"}))
	if r := h.list("/api/widgets/raw"); r.Status != 200 || string(r.Body) != "not json "+listCanary {
		t.Errorf("%d %s", r.Status, r.Body)
	}
}

func TestProjectionMissingFields(t *testing.T) {
	h := startList(t)
	var elems []string
	for i := 0; i < 30; i++ {
		elems = append(elems, fmt.Sprintf(`{"id":%d,"name":"n%d","token":"%s"}`, i, i, listCanary))
	}
	h.up.SetReply(jsonReply("[" + strings.Join(elems, ",") + `,{"id":30,"name":"n30","tags":["kept-tag-value"]}]`))
	r := h.list("/api/widgets")
	if r.Status != 200 || !strings.HasPrefix(string(r.Body), `[{"id":0,"name":"n0"},{"id":1,"name":"n1"},`) ||
		!strings.HasSuffix(string(r.Body), `{"id":30,"name":"n30","tags":["kept-tag-value"]}]`) {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	l := h.last()
	assertFields(t, l)
	if l["decision"] != "allow" || l["reason"] != "projection_missing:[].size,[].tags" || jsonNumber(l["status"]) != 200 {
		t.Errorf("%v", l)
	}
	if out := h.s.Out.String(); strings.Contains(out, listCanary) || strings.Contains(out, "kept-tag-value") ||
		strings.Count(out, "projection_missing") != 1 {
		t.Errorf("%s", out)
	}
}

func TestProjectionMissingReasonCap(t *testing.T) {
	h := startList(t)
	h.up.SetReply(jsonReply(`[{"x":1}]`))
	if r := h.list("/api/wide"); r.Status != 200 || string(r.Body) != `[{}]` {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	reason, _ := h.last()["reason"].(string)
	want := "projection_missing:[]." + strings.Repeat("w", 28) + "00,[]."
	if len(reason) != 256 || !strings.HasPrefix(reason, want) || strings.Contains(reason, "redacted") {
		t.Errorf("%d %q", len(reason), reason)
	}
}

func TestProjectionContentTypes(t *testing.T) {
	h := startList(t)
	for _, ct := range []string{"application/json", "APPLICATION/JSON;charset=UTF-8", "application/json ; charset=utf-8", "application/json\t;x=y"} {
		h.up.SetReply(jsonReply(`[{"id":1}]`, [2]string{"Content-Type", ct}))
		if r := h.list("/api/widgets"); r.Status != 200 || string(r.Body) != `[{"id":1}]` {
			t.Errorf("%q: %d %s", ct, r.Status, r.Body)
		}
	}
	for _, headers := range [][][2]string{
		{{"Content-Type", "text/html"}}, {{"Content-Type", "application/jsonx"}}, {{"Content-Type", "application/problem+json"}},
		{{"Content-Type", "text/json"}}, {{"Content-Type", ""}}, {{"X-Other", "application/json"}},
		{{"Content-Type", "application/json"}, {"Content-Type", "application/json"}},
	} {
		h.up.SetReply(jsonReply(`[{"id":1}]`, headers...))
		r := h.list("/api/widgets")
		if l := h.last(); r.Status != 502 || l["reason"] != "projection_content_type" {
			t.Errorf("%q: %d %v", headers, r.Status, l)
		}
		h.assertErrorBody(r, "bad_gateway")
	}
}

func TestProjectionStrictJSON(t *testing.T) {
	h := startList(t)
	deep := `[{"id":1,"x":` + strings.Repeat("[", projection.MaxDepth-1) + strings.Repeat("]", projection.MaxDepth-1) + `}]`
	for _, c := range []struct {
		body, reason string
	}{
		{"<html>" + listCanary + "</html>", "projection_syntax"}, {"\xef\xbb\xbf[]", "projection_bom"},
		{"[{\"id\":\"\xff\"}]", "projection_utf8"}, {`[{"id":NaN}]`, "projection_non_finite"}, {deep, "projection_depth"},
		{`"` + listCanary + `"`, "projection_type"}, {`[{"id":1,"id":2}]`, "projection_duplicate_key"},
		{`[{"id":"` + listCanary + `"}]` + listCanary, "projection_trailing_data"},
		{"[{\"id\":\"" + listCanary + "\",\"x\":\"\\ud800\"}]", "projection_surrogate"},
	} {
		h.up.SetReply(jsonReply(c.body))
		r := h.list("/api/widgets")
		h.assertErrorBody(r, "bad_gateway")
		if l := h.last(); r.Status != 502 || l["reason"] != c.reason || jsonNumber(l["upstream_status"]) != 200 || l["decision"] != "error" ||
			l["consumer"] != "consumer" {
			t.Errorf("%.80q: %d %v, want %s", c.body, r.Status, l, c.reason)
		}
	}
	if strings.Contains(h.s.Out.String(), listCanary) {
		t.Errorf("the log carries the canary")
	}
}

func TestProjectionEvery2xx(t *testing.T) {
	h := startList(t)
	for _, status := range []int{201, 203, 299} {
		h.up.SetReply(gatewaytest.HTTPReply(status, []byte(widgetList), [2]string{"Content-Type", "application/json"}))
		if r := h.list("/api/widgets"); r.Status != status || string(r.Body) != widgetProjected {
			t.Errorf("%d: %d %s", status, r.Status, r.Body)
		}
	}
	h.up.SetReply([]byte("HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\n\r\n"))
	h.assertStatus(h.list("/api/widgets"), 502, "projection_syntax")
	h.up.SetReply([]byte("HTTP/1.1 204 No Content\r\n\r\n"))
	h.assertStatus(h.list("/api/widgets"), 502, "projection_content_type")
}

func TestProjectionNon2xx(t *testing.T) {
	h := startList(t)
	for _, c := range []struct {
		status int
		reason string
	}{{500, "upstream_status"}, {401, "upstream_auth"}} {
		h.up.SetReply(gatewaytest.HTTPReply(c.status, []byte(widgetList), [2]string{"Content-Type", "application/json"}))
		r := h.list("/api/widgets")
		h.assertStatus(r, 502, c.reason)
		h.assertErrorBody(r, "bad_gateway")
	}
}

func paddedList(n int) []byte {
	head, tail := `[{"id":1,"pad":"`, `"}]`
	return []byte(head + strings.Repeat("p", n-len(head)-len(tail)) + tail)
}

func TestProjectionReplyCap(t *testing.T) {
	h := startList(t)
	body := paddedList(gateway.MaxUpstreamBody)
	if len(body) != 1<<20 {
		t.Fatal(len(body))
	}
	h.up.SetReply(gatewaytest.ChunkedReply(body, 4096))
	if r := h.list("/api/widgets"); r.Status != 200 || string(r.Body) != `[{"id":1}]` {
		t.Errorf("1 MiB chunked: %d %.80s", r.Status, r.Body)
	}
	h.up.SetReply(jsonReply(string(paddedList(gateway.MaxUpstreamBody + 1))))
	h.assertStatus(h.list("/api/widgets"), 502, "upstream_too_large")
	kept := []byte(`[{"id":"` + strings.Repeat("k", gateway.MaxUpstreamBody-11) + `"}]`)
	if len(kept) != 1<<20 {
		t.Fatal(len(kept))
	}
	h.up.SetReply(jsonReply(string(kept)))
	if r := h.list("/api/widgets"); r.Status != 200 || !bytes.Equal(r.Body, kept) {
		t.Errorf("1 MiB kept whole: %d %d", r.Status, len(r.Body))
	}
}

func TestProjectionShortWriteReason(t *testing.T) {
	h := startList(t)
	h.s.SetSendBuffer("upstream", 4096)
	h.up.SetReply(jsonReply(`[{"id":"` + strings.Repeat("k", 1<<19) + `"}]`))
	c := gatewaytest.NonReader(t, h.port, gatewaytest.Request("/api/widgets", "GET", "HTTP/1.1", [][2]string{{"Host", hostHeader},
		{"X-Example-Key", consumerKey}}, nil), 4096)
	defer c.Close()
	logs := h.s.WaitLogs(1, gatewaytest.Step+3*time.Second)
	if len(logs) != 1 || logs[0]["reason"] != "client_write_timeout" || logs[0]["decision"] != "allow" {
		t.Errorf("%v", logs)
	}
}

// the gateway asks for identity; an upstream that encodes its reply anyway is refused on every route, projected
// or not, and no encoded byte reaches the client
func TestEncodedReply(t *testing.T) {
	h := startList(t)
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write([]byte(`{"summary":{"count":1,"label":"x"},"version":"1","secret":"` + listCanary + `"}`))
	w.Close()
	h.up.SetReply(gatewaytest.HTTPReply(200, gz.Bytes(), [2]string{"Content-Type", "application/json"}, [2]string{"Content-Encoding", "gzip"}))
	for _, target := range []string{"/api/widgets/raw", "/api/panel"} {
		r := h.list(target)
		if r.Status != 502 || string(r.Body) != `{"error":"bad_gateway"}` || bytes.Contains(r.Raw, []byte{0x1f, 0x8b}) {
			t.Errorf("%s: %d %q", target, r.Status, r.Raw)
		}
		if _, has := r.Header("Content-Encoding"); has {
			t.Errorf("%s: %q", target, r.Headers)
		}
		l := h.last()
		if l["reason"] != "upstream_encoding" || jsonNumber(l["upstream_status"]) != 200 || l["consumer"] != "consumer" {
			t.Errorf("%s: %v", target, l)
		}
	}
	h.up.SetReply(gatewaytest.HTTPReply(200, []byte(`{"version":"1"}`), [2]string{"Content-Type", "application/json"},
		[2]string{"Content-Encoding", "identity"}))
	if r := h.list("/api/panel"); r.Status != 200 || string(r.Body) != `{"version":"1"}` {
		t.Errorf("identity: %d %s", r.Status, r.Body)
	}
}
