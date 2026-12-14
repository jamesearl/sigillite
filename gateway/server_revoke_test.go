package gateway_test

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
	"github.com/jamesearl/sigillite/reload"
)

// heads that each reach a different refusal on a listener that grants something; on a revoked one every one is
// the revocation's 401
func revokedHeads(key string) map[string][]byte {
	return map[string][]byte{
		"granted":         request("/Sessions", nil, key, "GET", "HTTP/1.1", nil),
		"no key":          request("/Sessions", nil, "", "GET", "HTTP/1.1", nil),
		"unknown key":     request("/Sessions", nil, wrongKey, "GET", "HTTP/1.1", nil),
		"unknown method":  request("/Sessions", nil, key, "BREW", "HTTP/1.1", nil),
		"credential form": request("/Sessions?AccessKey=x", nil, key, "GET", "HTTP/1.1", nil),
		"body":            request("/Sessions", [][2]string{{"Content-Length", "2"}}, key, "GET", "HTTP/1.1", []byte("{}")),
		"denied path":     request("/Users/x", nil, key, "GET", "HTTP/1.1", nil),
		"no route":        request("/System/Ping", nil, key, "GET", "HTTP/1.1", nil),
	}
}

func (p *pair) assertRevoked(id, reason string) {
	p.t.Helper()
	before := len(p.ups[id].Requests())
	for name, raw := range revokedHeads(p.keys[id]) {
		r := gatewaytest.Send(p.t, p.s.Port(id), raw)
		last := p.s.LastLog()
		if r.Status != 401 || string(r.Body) != `{"error":"unauthorized"}` || last["reason"] != reason || last["upstream"] != id ||
			last["consumer"] != nil || last["key"] != nil {
			p.t.Errorf("%s on %s: %d %q %v", name, id, r.Status, r.Body, last)
		}
	}
	if n := len(p.ups[id].Requests()); n != before {
		p.t.Errorf("%s forwarded %d requests while revoked", id, n-before)
	}
}

// an upstream's only consumer revoked by removing the upstream, by emptying its grants or by
// deleting the digest file; the first two load and apply at once; the third stays an error that says how to revoke
func TestRevokeOnlyConsumer(t *testing.T) {
	p := startPair(t, 16, nil, gateway.Options{})
	if r := p.get("beta"); r.Status != 200 {
		t.Fatalf("beta before: %d", r.Status)
	}
	spec := pairSpec(p.ups, 16, nil)
	spec.Upstreams = spec.Upstreams[:1]
	inst, _, err := reload.Load(gatewaytest.WriteMulti(t, spec), config.ReadFile)
	if err != nil {
		t.Fatalf("the removal does not load: %v", err)
	}
	if pending := p.s.G.Reload(inst); !reflect.DeepEqual(pending, []string{"removed:beta"}) {
		t.Errorf("%q", pending)
	}
	p.assertRevoked("beta", "upstream_removed")
	if r := p.get("alpha"); r.Status != 200 {
		t.Errorf("alpha: %d", r.Status)
	}
	spec = pairSpec(p.ups, 16, nil)
	spec.Upstreams[1].Grants = []gatewaytest.Grant{}
	if inst, _, err = reload.Load(gatewaytest.WriteMulti(t, spec), config.ReadFile); err != nil {
		t.Fatalf("an empty grant list does not load: %v", err)
	}
	if pending := p.s.G.Reload(inst); len(pending) != 0 {
		t.Errorf("%q", pending)
	}
	p.assertRevoked("beta", "no_grants")
	spec = pairSpec(p.ups, 16, nil)
	spec.Dir = t.TempDir()
	path := gatewaytest.WriteMulti(t, spec)
	os.Remove(filepath.Join(spec.Dir, "consumer.beta.1.sha256"))
	if _, _, err = reload.Load(path, config.ReadFile); err == nil || !strings.Contains(err.Error(), "retired") ||
		!strings.Contains(err.Error(), "remove its grant") {
		t.Errorf("the deleted digest file: %v", err)
	}
	p.assertRevoked("beta", "no_grants")
	if r := p.get("alpha"); r.Status != 200 {
		t.Errorf("alpha: %d", r.Status)
	}
}

func TestRevokeStartWithNoGrant(t *testing.T) {
	ups := map[string]*gatewaytest.Upstream{"alpha": gatewaytest.NewUpstream(t), "beta": gatewaytest.NewUpstream(t)}
	spec := pairSpec(ups, 16, nil)
	spec.Upstreams[1].Grants = nil
	p := &pair{t: t, ups: ups, keys: map[string]string{"alpha": consumerKey, "beta": otherKey}}
	p.s = gatewaytest.Start(t, gatewaytest.BuildMulti(t, spec), gateway.Options{})
	p.assertRevoked("beta", "no_grants")
	if r := p.get("alpha"); r.Status != 200 {
		t.Errorf("alpha: %d", r.Status)
	}
	p.s.G.LogStart(map[string]net.Listener{"alpha": p.s.Listener("alpha"), "beta": p.s.Listener("beta")})
	lines := p.lines("beta", "event", "start")
	if len(lines) != 1 {
		t.Fatalf("%v", lines)
	}
	if c, ok := lines[0]["consumers"].([]any); !ok || len(c) != 0 || jsonNumber(lines[0]["granted_routes"]) != 0 {
		t.Errorf("%v", lines[0])
	}
}

func TestRevokeRemovedListener(t *testing.T) {
	p := startPair(t, 6, map[string]int{"beta": 2}, gateway.Options{})
	spec := pairSpec(p.ups, 6, nil)
	spec.Upstreams = spec.Upstreams[:1]
	removed := gatewaytest.BuildMulti(t, spec)
	for i := 0; i < 2; i++ {
		if pending := p.s.G.Reload(removed); !reflect.DeepEqual(pending, []string{"removed:beta"}) {
			t.Errorf("reload %d: %q", i, pending)
		}
	}
	held := p.hold("beta", 2)
	waitFor(func() bool { return p.s.G.OpenConnections() == 2 })
	if r := p.get("beta"); r.Status != 0 || p.s.LastLog()["event"] != "connection_refused" {
		t.Errorf("over the removed listener's cap: %d %v", r.Status, p.s.LastLog())
	}
	for _, c := range held {
		gatewaytest.ResetClose(c)
	}
	if !waitFor(func() bool { return p.s.G.OpenConnections() == 0 }) {
		t.Errorf("%d open", p.s.G.OpenConnections())
	}
	for i := 0; i < 20; i++ {
		if r := p.get("beta"); r.Status != 401 {
			t.Fatalf("%d", r.Status)
		}
	}
	if r := p.get("alpha"); r.Status != 200 {
		t.Errorf("alpha %d", r.Status)
	}
}
