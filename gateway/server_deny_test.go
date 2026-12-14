package gateway_test

import (
	"encoding/json"
	"testing"

	"github.com/jamesearl/sigillite/gatewaytest"
)

func graphDenied(t *testing.T, deny ...any) []byte {
	var p map[string]any
	if err := json.Unmarshal(graphProfile(nil), &p); err != nil {
		t.Fatal(err)
	}
	p["deny"] = append(p["deny"].([]any), deny...)
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPOSTDenyRule(t *testing.T) {
	f := startForms(t, graphDenied(t, "POST /graph/admin/**", "POST /console", "POST /status"),
		[]gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: graphRoutes}}, upstreamKey, "", nil)
	key := [2]string{"X-Example-Key", consumerKey}
	for target, rule := range map[string]string{"/graph/admin": "POST /graph/admin/**", "/graph/admin/x": "POST /graph/admin/**",
		"/console": "POST /console", "/status": "POST /status"} {
		r := f.raw(gatewaytest.Request(target, "POST", "HTTP/1.1", [][2]string{{"Host", hostHeader}, key}, nil))
		if last := f.expect(r, 403, "deny:"+rule); last["consumer"] != "consumer" {
			t.Errorf("%s: %v", target, last)
		}
		// no body route takes the path, so a body there is refused before any rule, as on any other such path
		f.expect(f.raw(post(target, "application/json", pingBody)), 400, "body")
	}
	f.forwarded()
	f.expect(f.raw(post("/graph", "application/json", pingBody)), 200, nil)
	f.forwarded(f.forwardedPost("/graph", upstreamKey, pingBody))
	f.expect(f.send("/status", key), 200, nil)
	f.forwarded(f.head("/status", "X-Example-Key: "+upstreamKey))
}
