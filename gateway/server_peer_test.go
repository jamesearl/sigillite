package gateway_test

import (
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
)

// loopback holds all of 127.0.0.0/8, so each test client dials from its own address
func dialFrom(t *testing.T, ip string, port int) (*net.TCPConn, error) {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}, Timeout: time.Second}
	c, err := d.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}

// holdFrom opens n connections from ip that each send one byte, so they wait for the head deadline
func (p *pair) holdFrom(ip, id string, n int) []*net.TCPConn {
	p.t.Helper()
	var out []*net.TCPConn
	for i := 0; i < n; i++ {
		c, err := dialFrom(p.t, ip, p.s.Port(id))
		if err != nil {
			p.t.Fatal(err)
		}
		c.Write([]byte("G"))
		out = append(out, c)
		p.t.Cleanup(func() { gatewaytest.ResetClose(c) })
	}
	return out
}

func (p *pair) getFrom(ip, id string) gatewaytest.Response {
	p.t.Helper()
	c, err := dialFrom(p.t, ip, p.s.Port(id))
	if err != nil {
		p.t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(gatewaytest.Step))
	c.Write(request("/Sessions", nil, p.keys[id], "GET", "HTTP/1.1", nil))
	return gatewaytest.ParseResponse(gatewaytest.ReadToEOF(c))
}

func startPeerPair(t *testing.T, total int, perPeer map[string]int) *pair {
	t.Helper()
	ups := map[string]*gatewaytest.Upstream{"alpha": gatewaytest.NewUpstream(t), "beta": gatewaytest.NewUpstream(t)}
	p := &pair{t: t, ups: ups, keys: map[string]string{"alpha": consumerKey, "beta": otherKey}}
	p.s = gatewaytest.Start(t, gatewaytest.BuildMulti(t, peerSpec(ups, total, perPeer)), gateway.Options{ClientTimeout: 5 * time.Second})
	return p
}

func peerSpec(ups map[string]*gatewaytest.Upstream, total int, perPeer map[string]int) gatewaytest.MultiSpec {
	spec := pairSpec(ups, total, nil)
	for i := range spec.Upstreams {
		if n, ok := perPeer[spec.Upstreams[i].ID]; ok {
			spec.Upstreams[i].Fields["max_connections_per_peer"] = n
		}
	}
	return spec
}

// with max_connections_per_peer 1 the slow client holds one connection; its next is closed unanswered with a
// peer_refused line, and the granted consumer at another address is served
func TestPeerCap(t *testing.T) {
	p := startPeerPair(t, 4, map[string]int{"alpha": 1})
	p.holdFrom("127.0.0.2", "alpha", 1)
	waitFor(func() bool { return p.s.G.OpenConnections() == 1 })
	c, err := dialFrom(t, "127.0.0.2", p.s.Port("alpha"))
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("G"))
	if end, n := gatewaytest.Ending(c, 500*time.Millisecond); end == "" || n != 0 {
		t.Errorf("the second connection from one address: %q after %d bytes", end, n)
	}
	for i := 0; i < 2; i++ {
		if r := p.getFrom("127.0.0.2", "alpha"); r.Status != 0 {
			t.Errorf("a further connection from that address: %d", r.Status)
		}
	}
	waitFor(func() bool { return len(p.lines("alpha", "event", "peer_refused")) == 3 })
	refs := p.lines("alpha", "event", "peer_refused")
	if len(refs) != 3 {
		t.Fatalf("%v", refs)
	}
	for i, ref := range refs {
		if len(ref) != 5 || ref["peer"] != "127.0.0.2" || jsonNumber(ref["refused"]) != i+1 || ref["ts"] == nil {
			t.Errorf("refusal %d: %v", i+1, ref)
		}
	}
	if r := p.getFrom("127.0.0.1", "alpha"); r.Status != 200 {
		t.Errorf("the granted consumer: %d", r.Status)
	}
	// the listener's own cap still holds: a second holder fills the share of 2, and a third address is refused
	p.holdFrom("127.0.0.3", "alpha", 1)
	waitFor(func() bool { return p.s.G.OpenConnections() == 2 })
	if r := p.getFrom("127.0.0.4", "alpha"); r.Status != 0 {
		t.Errorf("over the listener's cap: %d", r.Status)
	}
	if n := len(p.lines("alpha", "event", "connection_refused")); n != 1 {
		t.Errorf("%d connection_refused", n)
	}
	p.holdFrom("127.0.0.2", "beta", 1)
	if r := p.getFrom("127.0.0.2", "beta"); r.Status != 200 {
		t.Errorf("beta: %d", r.Status)
	}
	if n := len(p.lines("beta", "event", "peer_refused")); n != 0 {
		t.Errorf("%d", n)
	}
}

func TestPeerCapFullShare(t *testing.T) {
	p := startPeerPair(t, 4, map[string]int{"alpha": 2})
	p.holdFrom("127.0.0.2", "alpha", 2)
	waitFor(func() bool { return p.s.G.OpenConnections() == 2 })
	for _, ip := range []string{"127.0.0.2", "127.0.0.3"} {
		if r := p.getFrom(ip, "alpha"); r.Status != 0 {
			t.Errorf("%s: %d", ip, r.Status)
		}
	}
	if n := len(p.lines("alpha", "event", "peer_refused")); n != 0 {
		t.Errorf("a full listener is no peer refusal: %d", n)
	}
}

func TestPeerAllowanceReturned(t *testing.T) {
	p := startPeerPair(t, 4, map[string]int{"alpha": 1})
	for i := 0; i < 50; i++ {
		if r := p.getFrom("127.0.0.1", "alpha"); r.Status != 200 {
			t.Fatalf("request %d: %d", i, r.Status)
		}
	}
	held := p.holdFrom("127.0.0.2", "alpha", 1)
	waitFor(func() bool { return p.s.G.OpenConnections() == 1 })
	gatewaytest.ResetClose(held[0])
	if !waitFor(func() bool { return p.s.G.OpenConnections() == 0 }) {
		t.Fatalf("%d open", p.s.G.OpenConnections())
	}
	if r := p.getFrom("127.0.0.2", "alpha"); r.Status != 200 {
		t.Errorf("the address after its connection ended: %d", r.Status)
	}
	if n := len(p.lines("alpha", "event", "peer_refused")); n != 0 {
		t.Errorf("%d", n)
	}
}

func TestPeerCapReload(t *testing.T) {
	p := startPeerPair(t, 4, nil)
	p.holdFrom("127.0.0.2", "alpha", 1)
	waitFor(func() bool { return p.s.G.OpenConnections() == 1 })
	if pending := p.s.G.Reload(gatewaytest.BuildMulti(t, peerSpec(p.ups, 4, map[string]int{"alpha": 1}))); len(pending) != 0 {
		t.Fatal(pending)
	}
	if r := p.getFrom("127.0.0.2", "alpha"); r.Status != 0 {
		t.Errorf("over the reloaded per-peer cap: %d", r.Status)
	}
	if r := p.getFrom("127.0.0.1", "alpha"); r.Status != 200 {
		t.Errorf("another address: %d", r.Status)
	}
	if pending := p.s.G.Reload(gatewaytest.BuildMulti(t, peerSpec(p.ups, 4, nil))); len(pending) != 0 {
		t.Fatal(pending)
	}
	if r := p.getFrom("127.0.0.2", "alpha"); r.Status != 200 {
		t.Errorf("with the cap off again: %d", r.Status)
	}
}
