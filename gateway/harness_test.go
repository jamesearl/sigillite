package gateway_test

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
)

const profileJSON = `{
  "name": "example-1",
  "path_case": "insensitive",
  "key_pattern": "[A-Za-z0-9]{16,128}",
  "inbound": {"form": "scheme_params", "header": "Authorization", "scheme": "Example", "param": "Token"},
  "refuse": {"headers": ["X-Example-Token", "X-Legacy-Token", "X-Example-Authorization"],
             "query": ["AccessKey", "access_key"]},
  "outbound": {"form": "header", "header": "Authorization",
               "template": "Example Client=\"sigillite\", Device=\"{consumer}\", DeviceId=\"sigillite-{consumer}\", Version=\"1\", Token=\"{key}\""},
  "deny": ["GET /Auth/**", "GET /Devices/**", "GET /Items/*/Download", "GET /Library/**", "GET /Sessions/*/**",
           "GET /System/Configuration/**", "GET /System/Info/**", "GET /System/Logs/**", "GET /Users/**"],
  "routes": {
    "sessions": {"method": "GET", "path": "/Sessions"},
    "ping": {"method": "GET", "path": "/System/Ping"},
    "similar": {"method": "GET", "path": "/Items/*/Similar"}
  }
}`

const upstreamKey = "ThrowawayUpstreamKey0123456789ab"

var (
	consumerKey = gatewaytest.FakeKey("sigillite throwaway consumer key")
	otherKey    = gatewaytest.FakeKey("sigillite throwaway other key")
	wrongKey    = gatewaytest.FakeKey("sigillite throwaway wrong key")
	expires     = time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)
)

// sdkHeader is the shape a client SDK builds: every field, the token last
func sdkHeader(key string) string {
	return `Example Client="Consumer", Device="Consumer", DeviceId="consumer", Version="0.0.1", Token="` + key + `"`
}

func ex(params string) string { return "Example " + params }

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	c.now = t
	c.mu.Unlock()
}

func (c *clock) get() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.now.IsZero() {
		return gatewaytest.Clock()
	}
	return c.now
}

type setup struct {
	grants        []gatewaytest.Grant
	clientTimeout time.Duration
	timeout       float64
	inFlight      int
	maxConns      int
	compare       func(a, b []byte) int
	upstreamPort  int
	clock         func() time.Time
}

type harness struct {
	t     *testing.T
	s     *gatewaytest.Server
	up    *gatewaytest.Upstream
	inst  *config.Instance
	clock *clock
	port  int
}

func defaultGrants() []gatewaytest.Grant {
	return []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: []string{"sessions", "ping"}}}
}

func start(t *testing.T, s setup) *harness {
	t.Helper()
	if s.grants == nil {
		s.grants = defaultGrants()
	}
	if s.clientTimeout == 0 {
		s.clientTimeout = time.Second
	}
	if s.timeout == 0 {
		s.timeout = 1
	}
	if s.inFlight == 0 {
		s.inFlight = 8
	}
	h := &harness{t: t, up: gatewaytest.NewUpstream(t), clock: &clock{}}
	port := s.upstreamPort
	if port == 0 {
		port = h.up.Port()
	}
	h.inst = gatewaytest.Build(t, gatewaytest.Spec{Profile: []byte(profileJSON), UpstreamKey: upstreamKey,
		UpstreamPort: port, Grants: s.grants, Edit: func(cfg map[string]any) {
			u := cfg["upstreams"].([]any)[0].(map[string]any)
			u["timeout_s"] = s.timeout
			u["in_flight"] = s.inFlight
			if s.maxConns != 0 {
				cfg["max_connections"] = s.maxConns
			}
		}})
	clk := s.clock
	if clk == nil {
		clk = h.clock.get
	}
	h.s = gatewaytest.Start(t, h.inst, gateway.Options{Clock: clk, ClientTimeout: s.clientTimeout}, func(g *gateway.Gateway) {
		if s.compare != nil {
			g.SetCompare(s.compare)
		}
	})
	h.port = h.s.Port("upstream")
	return h
}

const hostHeader = "gateway.test:8096"

// request builds a raw request with Host first and, when key is set, the sdk Authorization second
func request(target string, headers [][2]string, key, method, version string, body []byte) []byte {
	hs := [][2]string{{"Host", hostHeader}}
	if key != "" {
		hs = append(hs, [2]string{"Authorization", sdkHeader(key)})
	}
	return gatewaytest.Request(target, method, version, append(hs, headers...), body)
}

func (h *harness) send(raw []byte) gatewaytest.Response {
	return gatewaytest.Send(h.t, h.port, raw)
}

func (h *harness) get(target string, headers ...[2]string) gatewaytest.Response {
	return h.send(request(target, headers, consumerKey, "GET", "HTTP/1.1", nil))
}

func (h *harness) getAs(key, method, target string, headers ...[2]string) gatewaytest.Response {
	return h.send(request(target, headers, key, method, "HTTP/1.1", nil))
}

func (h *harness) logs() []map[string]any { return h.s.Logs() }

func (h *harness) last() map[string]any { return h.s.LastLog() }

func (h *harness) assertStatus(r gatewaytest.Response, status int, reason string) {
	h.t.Helper()
	if r.Status != status {
		h.t.Errorf("status %d, want %d (body %q)", r.Status, status, r.Body)
		return
	}
	if reason != "" {
		if got := h.last()["reason"]; got != reason {
			h.t.Errorf("reason %v, want %s", got, reason)
		}
	}
}

func (h *harness) assertNothingForwarded() {
	h.t.Helper()
	time.Sleep(50 * time.Millisecond)
	if got := h.up.Requests(); len(got) != 0 {
		h.t.Errorf("forwarded %d requests: %q", len(got), got[0])
	}
}

func (h *harness) assertErrorBody(r gatewaytest.Response, errName string) {
	h.t.Helper()
	if got := strings.Join(r.Names(), ","); got != "Content-Type,Content-Length,Cache-Control,Connection" {
		h.t.Errorf("headers %s", got)
	}
	if ct, _ := r.Header("Content-Type"); ct != "application/json" {
		h.t.Errorf("content type %q", ct)
	}
	if want := `{"error":"` + errName + `"}`; string(r.Body) != want {
		h.t.Errorf("body %q, want %q", r.Body, want)
	}
}

func (h *harness) upstreamHead(path, accept string) string {
	return "GET " + path + " HTTP/1.1\r\n" +
		fmt.Sprintf("Host: 127.0.0.1:%d\r\n", h.up.Port()) +
		`Authorization: Example Client="sigillite", Device="consumer", DeviceId="sigillite-consumer", Version="1", Token="` +
		upstreamKey + "\"\r\n" +
		"Accept: " + accept + "\r\n" +
		"Accept-Encoding: identity\r\n" +
		"Connection: close\r\n\r\n"
}

func (h *harness) assertForwardedExactly(heads ...string) {
	h.t.Helper()
	time.Sleep(20 * time.Millisecond)
	got := h.up.Requests()
	if len(got) != len(heads) {
		h.t.Fatalf("forwarded %d, want %d: %q", len(got), len(heads), got)
	}
	for i := range heads {
		if string(got[i]) != heads[i] {
			h.t.Errorf("forwarded\n%q\nwant\n%q", got[i], heads[i])
		}
	}
}

func requestLines(reqs [][]byte) []string {
	var out []string
	for _, r := range reqs {
		out = append(out, strings.SplitN(string(r), "\r\n", 2)[0])
	}
	return out
}

func waitFor(cond func() bool) bool {
	deadline := time.Now().Add(gatewaytest.Step)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond()
}

func reasons(logs []map[string]any) []string {
	var out []string
	for _, l := range logs {
		if r, ok := l["reason"].(string); ok {
			out = append(out, r)
		}
	}
	return out
}

func countReason(logs []map[string]any, reason string) int {
	n := 0
	for _, l := range logs {
		if l["reason"] == reason {
			n++
		}
	}
	return n
}

type compareSpy struct {
	mu    sync.Mutex
	calls [][2]string
}

func (s *compareSpy) compare(a, b []byte) int {
	s.mu.Lock()
	s.calls = append(s.calls, [2]string{string(a), string(b)})
	s.mu.Unlock()
	return subtle.ConstantTimeCompare(a, b)
}

func (s *compareSpy) take() [][2]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.calls
	s.calls = nil
	return out
}

func jsonNumber(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	}
	return -1
}

func connect(t *testing.T, port int) *net.TCPConn {
	return gatewaytest.Connect(t, port)
}
