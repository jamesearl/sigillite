package gateway_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
	"github.com/jamesearl/sigillite/reload"
)

// two upstreams on one profile; holders[i] is the key of the consumer's grant on upstream i
func isolationSpec(upA, upB *gatewaytest.Upstream, dir string, holders [2]string) gatewaytest.MultiSpec {
	grant := func(key string) []gatewaytest.Grant {
		return []gatewaytest.Grant{{Consumer: "consumer", Key: key, Routes: []string{"sessions"}}}
	}
	return gatewaytest.MultiSpec{Dir: dir, Profiles: map[string][]byte{"p": []byte(profileJSON)},
		Upstreams: []gatewaytest.UpstreamSpec{
			{ID: "alpha", Profile: "p", Key: upstreamKey, Port: upA.Port(), Grants: grant(holders[0]), Fields: map[string]any{"timeout_s": 5}},
			{ID: "beta", Profile: "p", Key: nextUpstreamKey, Port: upB.Port(), Grants: grant(holders[1]), Fields: map[string]any{"timeout_s": 5}}}}
}

func TestIsolationKeySwap(t *testing.T) {
	upA, upB := gatewaytest.NewUpstream(t), gatewaytest.NewUpstream(t)
	s := gatewaytest.Start(t, gatewaytest.BuildMulti(t, isolationSpec(upA, upB, "", [2]string{consumerKey, otherKey})),
		gateway.Options{ClientTimeout: 5 * time.Second})
	check := func(when string, cases [][4]string) {
		t.Helper()
		for _, c := range cases {
			r := gatewaytest.Send(t, s.Port(c[0]), request("/Sessions", nil, c[1], "GET", "HTTP/1.1", nil))
			last := s.LastLog()
			want := 200
			if c[2] != "" {
				want = 401
			}
			if r.Status != want || last["upstream"] != c[0] || c[2] != "" && last["reason"] != c[2] || fmtAny(last["key"]) != c[3] {
				t.Errorf("%s: %s with %s...: %d %v", when, c[0], c[1][:6], r.Status, last)
			}
		}
	}
	check("before", [][4]string{{"alpha", consumerKey, "", "consumer/alpha#1"}, {"beta", consumerKey, "unknown_token", "<nil>"},
		{"beta", otherKey, "", "consumer/beta#1"}, {"alpha", otherKey, "unknown_token", "<nil>"}})
	if pending := s.G.Reload(gatewaytest.BuildMulti(t, isolationSpec(upA, upB, "", [2]string{otherKey, consumerKey}))); len(pending) != 0 {
		t.Fatal(pending)
	}
	check("after", [][4]string{{"alpha", consumerKey, "unknown_token", "<nil>"}, {"beta", consumerKey, "", "consumer/beta#1"},
		{"beta", otherKey, "unknown_token", "<nil>"}, {"alpha", otherKey, "", "consumer/alpha#1"}})
	a, b := upA.Requests(), upB.Requests()
	if len(a) != 2 || len(b) != 2 {
		t.Fatalf("%d %d", len(a), len(b))
	}
	for _, r := range append(a, b...) {
		if bytes.Contains(r, []byte(consumerKey)) || bytes.Contains(r, []byte(otherKey)) {
			t.Errorf("a consumer key upstream: %q", r)
		}
	}
	for _, r := range a {
		if !bytes.Contains(r, []byte(upstreamKey)) || bytes.Contains(r, []byte(nextUpstreamKey)) {
			t.Errorf("alpha got %q", r)
		}
	}
	for _, r := range b {
		if !bytes.Contains(r, []byte(nextUpstreamKey)) || bytes.Contains(r, []byte(upstreamKey)) {
			t.Errorf("beta got %q", r)
		}
	}
}

func fmtAny(v any) string {
	if v == nil {
		return "<nil>"
	}
	return v.(string)
}

func TestIsolationSharedKeyReload(t *testing.T) {
	upA, upB := gatewaytest.NewUpstream(t), gatewaytest.NewUpstream(t)
	dir := t.TempDir()
	path := gatewaytest.WriteMulti(t, isolationSpec(upA, upB, dir, [2]string{consumerKey, otherKey}))
	inst, snap, err := reload.Load(path, config.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	s := gatewaytest.Start(t, inst, gateway.Options{ClientTimeout: 5 * time.Second})
	w := reload.New(path, config.ReadFile, snap, s.G.Reload, s.G.Log)
	gatewaytest.WriteMulti(t, isolationSpec(upA, upB, dir, [2]string{consumerKey, consumerKey}))
	for i := 0; i < 6; i++ {
		w.Poll()
	}
	errs := 0
	for _, l := range s.Logs() {
		if l["event"] == "reload_error" {
			errs++
			if !strings.Contains(l["error"].(string), "digest used by another key") {
				t.Errorf("%v", l)
			}
		}
	}
	if errs != 1 {
		t.Errorf("%d reload errors", errs)
	}
	if r := gatewaytest.Send(t, s.Port("beta"), request("/Sessions", nil, consumerKey, "GET", "HTTP/1.1", nil)); r.Status != 401 ||
		s.LastLog()["reason"] != "unknown_token" {
		t.Errorf("beta: %d %v", r.Status, s.LastLog())
	}
	if r := gatewaytest.Send(t, s.Port("beta"), request("/Sessions", nil, otherKey, "GET", "HTTP/1.1", nil)); r.Status != 200 {
		t.Errorf("beta's own key: %d", r.Status)
	}
	if r := gatewaytest.Send(t, s.Port("alpha"), request("/Sessions", nil, consumerKey, "GET", "HTTP/1.1", nil)); r.Status != 200 {
		t.Errorf("alpha: %d", r.Status)
	}
}

// a request is decided on the state current when its head is complete: a head begun before a reload that
// retires its key, or brings it back, and finished after it, gets the new state's answer
func TestIsolationReloadMidHead(t *testing.T) {
	up := gatewaytest.NewUpstream(t)
	build := func(retireFirst bool) *config.Instance {
		return gatewaytest.BuildMulti(t, reloadSpec(up, upstreamKey, rotatingGrant(retireFirst), nil))
	}
	s := gatewaytest.Start(t, build(false), gateway.Options{ClientTimeout: 5 * time.Second})
	for _, c := range []struct {
		next   bool
		status int
		reason any
	}{{true, 401, "retired"}, {false, 200, nil}} {
		c0 := connect(t, s.Port("upstream"))
		c0.Write([]byte("GET /Sessions HTTP/1.1\r\nHost: " + hostHeader + "\r\nAuthorization: "))
		waitFor(func() bool { return s.G.OpenConnections() == 1 })
		time.Sleep(50 * time.Millisecond)
		if pending := s.G.Reload(build(c.next)); len(pending) != 0 {
			t.Fatal(pending)
		}
		c0.Write([]byte(sdkHeader(consumerKey) + "\r\n\r\n"))
		r := gatewaytest.ParseResponse(gatewaytest.ReadToEOF(c0))
		c0.Close()
		if last := s.LastLog(); r.Status != c.status || last["reason"] != c.reason || last["key"] != "consumer/upstream#1" {
			t.Errorf("retired %v: %d %v", c.next, r.Status, last)
		}
	}
}

// the 401 reasons come in one order: unknown_token, bad_username, retired, expired; a wrong username on a
// retired key after the shared expiry is bad_username
func TestIsolationReasonOrder(t *testing.T) {
	grants := []gatewaytest.Grant{{Consumer: "consumer", Username: "consumer-usr", Routes: []string{"sessions"},
		Keys: []gatewaytest.Key{{N: 1, Key: consumerKey, Retired: true}, {N: 2, Key: otherKey}}}}
	up := gatewaytest.NewUpstream(t)
	inst := gatewaytest.BuildMulti(t, gatewaytest.MultiSpec{Profiles: map[string][]byte{"p": formProfile(map[string]any{"form": "basic"}, bearerOut)},
		Upstreams: []gatewaytest.UpstreamSpec{{ID: "upstream", Profile: "p", Key: upstreamKey, Port: up.Port(), Grants: grants}}})
	clk := &clock{}
	s := gatewaytest.Start(t, inst, gateway.Options{ClientTimeout: time.Second, Clock: clk.get})
	clk.set(expires.Add(time.Hour))
	for _, c := range []struct {
		user, key, reason string
	}{
		{"wrong", wrongKey, "unknown_token"}, {"wrong", consumerKey, "bad_username"}, {"wrong", otherKey, "bad_username"},
		{"consumer-usr", consumerKey, "retired"}, {"consumer-usr", otherKey, "expired"},
	} {
		r := gatewaytest.Send(t, s.Port("upstream"), gatewaytest.Request("/Sessions", "GET", "HTTP/1.1",
			[][2]string{{"Host", hostHeader}, {"Authorization", basicValue(c.user, c.key)}}, nil))
		if r.Status != 401 || s.LastLog()["reason"] != c.reason {
			t.Errorf("%s %s...: %d %v", c.user, c.key[:6], r.Status, s.LastLog())
		}
	}
	if len(up.Requests()) != 0 {
		t.Errorf("%q", up.Requests())
	}
}
