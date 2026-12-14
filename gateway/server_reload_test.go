package gateway_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
)

const nextUpstreamKey = "ThrowawayNextUpstreamKey01234567"

func reloadSpec(up *gatewaytest.Upstream, key string, grants []gatewaytest.Grant, fields map[string]any) gatewaytest.MultiSpec {
	if fields == nil {
		fields = map[string]any{"timeout_s": 5}
	}
	return gatewaytest.MultiSpec{Profiles: map[string][]byte{"p": []byte(profileJSON)},
		Upstreams: []gatewaytest.UpstreamSpec{{ID: "upstream", Profile: "p", Key: key, Port: up.Port(), Grants: grants, Fields: fields}}}
}

func sendKey(t *testing.T, s *gatewaytest.Server, key, target string) gatewaytest.Response {
	return gatewaytest.Send(t, s.Port("upstream"), request(target, nil, key, "GET", "HTTP/1.1", nil))
}

func TestReloadInFlightRequest(t *testing.T) {
	up := gatewaytest.NewUpstream(t)
	s := gatewaytest.Start(t, gatewaytest.BuildMulti(t, reloadSpec(up, upstreamKey, defaultGrants(), nil)), gateway.Options{ClientTimeout: 5 * time.Second})
	up.Hold()
	done := make(chan gatewaytest.Response, 1)
	go func() { done <- sendKey(t, s, consumerKey, "/Sessions") }()
	if !up.WaitFor(1) {
		t.Fatal("no upstream request")
	}
	grants := []gatewaytest.Grant{{Consumer: "consumer", Routes: []string{"ping"},
		Keys: []gatewaytest.Key{{N: 1, Key: consumerKey, Retired: true}, {N: 2, Key: otherKey}}}}
	if pending := s.G.Reload(gatewaytest.BuildMulti(t, reloadSpec(up, nextUpstreamKey, grants, nil))); len(pending) != 0 {
		t.Fatal(pending)
	}
	up.Release()
	if r := <-done; r.Status != 200 {
		t.Errorf("the held request: %d", r.Status)
	}
	if held := s.LastLog(); held["key"] != "consumer/upstream#1" || held["reason"] != nil {
		t.Errorf("%v", held)
	}
	if reqs := up.Requests(); len(reqs) != 1 || !bytes.Contains(reqs[0], []byte(upstreamKey)) {
		t.Errorf("%q", reqs)
	}
	if r := sendKey(t, s, consumerKey, "/Sessions"); r.Status != 401 || s.LastLog()["reason"] != "retired" {
		t.Errorf("%d %v", r.Status, s.LastLog())
	}
	if r := sendKey(t, s, otherKey, "/Sessions"); r.Status != 403 || s.LastLog()["reason"] != "no_rule" {
		t.Errorf("%d %v", r.Status, s.LastLog())
	}
	if r := sendKey(t, s, otherKey, "/System/Ping"); r.Status != 200 || s.LastLog()["key"] != "consumer/upstream#2" {
		t.Errorf("%d %v", r.Status, s.LastLog())
	}
	if reqs := up.Requests(); len(reqs) != 2 || !bytes.Contains(reqs[1], []byte(nextUpstreamKey)) {
		t.Errorf("%q", reqs)
	}
}

func twoUpstreams(upA, upB *gatewaytest.Upstream) gatewaytest.MultiSpec {
	return gatewaytest.MultiSpec{Profiles: map[string][]byte{"p": []byte(profileJSON)},
		Upstreams: []gatewaytest.UpstreamSpec{
			{ID: "alpha", Profile: "p", Key: upstreamKey, Port: upA.Port(), Grants: defaultGrants()},
			{ID: "beta", Profile: "p", Key: nextUpstreamKey, Port: upB.Port(),
				Grants: []gatewaytest.Grant{{Consumer: "consumer", Key: otherKey, Routes: []string{"sessions"}}}}}}
}

// a reload never opens, moves or closes a listener, and applies everything else at once. A
// listener stays its upstream id's, at the port it was bound to: a moved upstream is served there on its new
// config, a removed one (a rename included) refuses every request, and an added one is not served. Reload
// returns what a restart is still needed for, counted from the listeners bound at start
func TestReloadListenerChanges(t *testing.T) {
	upA, upB := gatewaytest.NewUpstream(t), gatewaytest.NewUpstream(t)
	spec := twoUpstreams(upA, upB)
	original := gatewaytest.BuildMulti(t, spec)
	s := gatewaytest.Start(t, original, gateway.Options{ClientTimeout: time.Second})
	load := func(edit func(cfg map[string]any)) *config.Instance {
		t.Helper()
		path := gatewaytest.WriteMulti(t, spec)
		inst, err := config.Load(path, func(p string) ([]byte, error) {
			data, err := config.ReadFile(p)
			if err != nil || p != path {
				return data, err
			}
			return editJSON(t, data, edit), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return inst
	}
	ups := func(cfg map[string]any) []any { return cfg["upstreams"].([]any) }
	beta := func() (int, any) {
		r := gatewaytest.Send(t, s.Port("beta"), request("/Sessions", nil, otherKey, "GET", "HTTP/1.1", nil))
		return r.Status, s.LastLog()["reason"]
	}
	for _, c := range []struct {
		name    string
		edit    func(cfg map[string]any)
		pending []string
		status  int
		reason  any
	}{
		{"removed", func(cfg map[string]any) { cfg["upstreams"] = ups(cfg)[:1] }, []string{"removed:beta"}, 401, "upstream_removed"},
		{"added", func(cfg map[string]any) { cfg["upstreams"] = append(ups(cfg), third(t, ups(cfg)[1])) }, []string{"added:gamma"}, 200, nil},
		{"renamed", func(cfg map[string]any) { ups(cfg)[1].(map[string]any)["id"] = "gamma" }, []string{"added:gamma", "removed:beta"}, 401, "upstream_removed"},
		{"listen ip", func(cfg map[string]any) { cfg["listen_host"] = "0.0.0.0" }, []string{"listen_host"}, 200, nil},
		{"both ports", func(cfg map[string]any) {
			ups(cfg)[0].(map[string]any)["listen_port"], ups(cfg)[1].(map[string]any)["listen_port"] = 10001, 10000
		}, []string{"moved:alpha", "moved:beta"}, 200, nil},
		{"reordered", func(cfg map[string]any) { u := ups(cfg); u[0], u[1] = u[1], u[0] }, []string{}, 200, nil},
		{"moved and its grant narrowed", func(cfg map[string]any) {
			ups(cfg)[1].(map[string]any)["listen_port"] = 10005
			ups(cfg)[1].(map[string]any)["grants"].([]any)[0].(map[string]any)["routes"] = []any{"ping"}
		}, []string{"moved:beta"}, 403, "no_rule"},
	} {
		if pending := s.G.Reload(load(c.edit)); !reflect.DeepEqual(pending, c.pending) {
			t.Errorf("%s: pending %q, want %q", c.name, pending, c.pending)
		}
		if st, reason := beta(); st != c.status || reason != c.reason {
			t.Errorf("%s: beta %d %v, want %d %v", c.name, st, reason, c.status, c.reason)
		}
		if pending := s.G.Reload(original); len(pending) != 0 {
			t.Errorf("%s: back to the original: %q", c.name, pending)
		}
		if st, reason := beta(); st != 200 || reason != nil {
			t.Errorf("%s: beta back: %d %v", c.name, st, reason)
		}
	}
}

func editJSON(t *testing.T, data []byte, edit func(cfg map[string]any)) []byte {
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	edit(cfg)
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func third(t *testing.T, like any) map[string]any {
	m := map[string]any{}
	for k, v := range like.(map[string]any) {
		m[k] = v
	}
	m["id"], m["listen_port"] = "gamma", 10002
	path := writer(t)("gamma.sha256", []byte(gatewaytest.Digest(wrongKey)))
	m["grants"] = []any{map[string]any{"consumer": "consumer", "routes": []any{"sessions"}, "digest_file": path}}
	return m
}

func writer(t *testing.T) func(name string, data []byte) string {
	dir := t.TempDir()
	return func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
}

func TestReloadCaps(t *testing.T) {
	up := gatewaytest.NewUpstream(t)
	spec := reloadSpec(up, upstreamKey, defaultGrants(), map[string]any{"timeout_s": 5, "in_flight": 4})
	spec.MaxConnections = 8
	s := gatewaytest.Start(t, gatewaytest.BuildMulti(t, spec), gateway.Options{ClientTimeout: 5 * time.Second})
	spec = reloadSpec(up, upstreamKey, defaultGrants(), map[string]any{"timeout_s": 5, "in_flight": 1})
	spec.MaxConnections = 3
	if pending := s.G.Reload(gatewaytest.BuildMulti(t, spec)); len(pending) != 0 {
		t.Fatal(pending)
	}
	up.Hold()
	done := make(chan int, 1)
	go func() { done <- sendKey(t, s, consumerKey, "/Sessions").Status }()
	if !up.WaitFor(1) {
		t.Fatal("no upstream request")
	}
	if r := sendKey(t, s, consumerKey, "/Sessions"); r.Status != 503 {
		t.Errorf("over the reloaded in-flight cap: %d", r.Status)
	}
	// one held request and two silent connections fill the reloaded connection cap of 3
	a, b := connect(t, s.Port("upstream")), connect(t, s.Port("upstream"))
	defer a.Close()
	defer b.Close()
	waitFor(func() bool { return s.G.OpenConnections() == 3 })
	if r := sendKey(t, s, consumerKey, "/Sessions"); r.Status != 0 || s.LastLog()["event"] != "connection_refused" {
		t.Errorf("over the reloaded connection cap: %d %v", r.Status, s.LastLog())
	}
	up.Release()
	if st := <-done; st != 200 {
		t.Errorf("%d", st)
	}
}

func TestReloadKeyScrub(t *testing.T) {
	up := gatewaytest.NewUpstream(t)
	s := gatewaytest.Start(t, gatewaytest.BuildMulti(t, reloadSpec(up, upstreamKey, defaultGrants(), nil)), gateway.Options{ClientTimeout: time.Second})
	if pending := s.G.Reload(gatewaytest.BuildMulti(t, reloadSpec(up, nextUpstreamKey, defaultGrants(), nil))); len(pending) != 0 {
		t.Fatal(pending)
	}
	for _, k := range []string{upstreamKey, nextUpstreamKey} {
		sendKey(t, s, consumerKey, "/x/"+k[3:11])
		if got := s.LastLog()["path"]; got != "/x/<redacted>" {
			t.Errorf("%v", got)
		}
	}
}

// each request racing a reload is answered on one whole state, and nothing races (run with -race)
func TestReloadRace(t *testing.T) {
	up := gatewaytest.NewUpstream(t)
	a := gatewaytest.BuildMulti(t, reloadSpec(up, upstreamKey, defaultGrants(), nil))
	b := gatewaytest.BuildMulti(t, reloadSpec(up, nextUpstreamKey, rotatingGrant(true), nil))
	s := gatewaytest.Start(t, a, gateway.Options{ClientTimeout: 5 * time.Second})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			key := []string{consumerKey, otherKey}[i%2]
			for {
				select {
				case <-stop:
					return
				default:
				}
				if st := sendKey(t, s, key, "/Sessions").Status; st != 200 && st != 401 {
					bad.Add(1)
				}
			}
		}(i)
	}
	for i := 0; i < 60; i++ {
		if pending := s.G.Reload([]*config.Instance{a, b}[i%2]); len(pending) != 0 {
			t.Fatal(pending)
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	if bad.Load() != 0 {
		t.Errorf("%d answers other than 200 or 401", bad.Load())
	}
	// key #1 passes only in state a, which sends a's upstream key; #2 only in b, with b's
	allowed := map[any]int{}
	for _, l := range s.Logs() {
		if l["decision"] == "allow" {
			allowed[l["key"]]++
		}
	}
	sent := map[string]int{}
	for _, r := range up.Requests() {
		switch {
		case bytes.Contains(r, []byte(upstreamKey)) && !bytes.Contains(r, []byte(nextUpstreamKey)):
			sent["a"]++
		case bytes.Contains(r, []byte(nextUpstreamKey)) && !bytes.Contains(r, []byte(upstreamKey)):
			sent["b"]++
		default:
			sent["mixed"]++
		}
	}
	if allowed["consumer/upstream#1"] != sent["a"] || allowed["consumer/upstream#2"] != sent["b"] || sent["mixed"] != 0 ||
		sent["a"] == 0 || sent["b"] == 0 || len(allowed) != 2 {
		t.Errorf("allowed %v, sent %v", allowed, sent)
	}
}
