package gateway_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
)

func TestTwoUpstreams(t *testing.T) {
	upA, upB := gatewaytest.NewUpstream(t), gatewaytest.NewUpstream(t)
	dir := t.TempDir()
	write := func(name, data string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(data), 0o600)
		return p
	}
	inst := gatewaytest.Build(t, gatewaytest.Spec{Profile: []byte(profileJSON), UpstreamKey: upstreamKey, UpstreamPort: upA.Port(),
		Grants: []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: []string{"sessions"}}},
		Edit: func(cfg map[string]any) {
			first := cfg["upstreams"].([]any)[0].(map[string]any)
			second := map[string]any{"id": "other", "profile": "profile", "listen_port": 2,
				"target": map[string]any{"host": "127.0.0.1", "port": upB.Port()}, "key_file": write("b.key", "OtherThrowawayUpstreamKey0123456"),
				"grants": []any{map[string]any{"consumer": "consumer", "routes": []any{"ping"},
					"digest_file": write("b.sha256", gatewaytest.Digest(otherKey))}}}
			cfg["upstreams"] = []any{first, second}
		}})
	s := gatewaytest.Start(t, inst, gateway.Options{ClientTimeout: time.Second})
	send := func(id, key, target string) gatewaytest.Response {
		return gatewaytest.Send(t, s.Port(id), request(target, nil, key, "GET", "HTTP/1.1", nil))
	}
	for _, c := range []struct {
		id, key, target, reason string
		status                  int
	}{{"upstream", consumerKey, "/Sessions", "", 200}, {"other", otherKey, "/System/Ping", "", 200},
		{"other", consumerKey, "/System/Ping", "unknown_token", 401}, {"upstream", otherKey, "/Sessions", "unknown_token", 401},
		{"upstream", consumerKey, "/System/Ping", "no_rule", 403}, {"other", otherKey, "/Sessions", "no_rule", 403}} {
		r := send(c.id, c.key, c.target)
		last := s.LastLog()
		if r.Status != c.status || c.reason != "" && last["reason"] != c.reason || last["upstream"] != c.id {
			t.Errorf("%s %s: %d %v", c.id, c.target, r.Status, last)
		}
	}
	a, b := upA.Requests(), upB.Requests()
	if len(a) != 1 || len(b) != 1 || !strings.Contains(string(a[0]), upstreamKey) || !strings.Contains(string(b[0]), "OtherThrowawayUpstreamKey0123456") ||
		!strings.Contains(string(b[0]), fmt.Sprintf("Host: 127.0.0.1:%d", upB.Port())) {
		t.Errorf("%q %q", a, b)
	}
	// the scrubber holds every upstream's key windows, whichever listener the bytes arrive on
	for _, c := range []struct{ id, target string }{{"upstream", "/x/" + "OtherThrowawayUpstreamKey0123456"[:8]},
		{"other", "/x/" + upstreamKey[24:]}, {"upstream", "/Sessions?" + "OtherThrowawayUpstreamKey0123456"[:10]}} {
		send(c.id, consumerKey, c.target)
		if last := s.LastLog(); last["upstream"] != c.id || strings.Contains(fmt.Sprint(last["path"], last["query_keys"]), c.target[len(c.target)-8:]) {
			t.Errorf("%s %s: %v", c.id, c.target, last)
		}
	}
	for _, k := range []string{upstreamKey, "OtherThrowawayUpstreamKey0123456"} {
		for i := 0; i+8 <= len(k); i++ {
			if strings.Contains(s.Out.String(), k[i:i+8]) {
				t.Errorf("window %q logged", k[i:i+8])
			}
		}
	}
}
