package gateway_test

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gatewaytest"
)

const previousKey = "ThrowawayPreviousKey0123456789ab"

func rotatingGrant(retireFirst bool) []gatewaytest.Grant {
	return []gatewaytest.Grant{{Consumer: "consumer", Routes: []string{"sessions", "ping"},
		Keys: []gatewaytest.Key{{N: 1, Key: consumerKey, Retired: retireFirst}, {N: 2, Key: otherKey}}}}
}

func TestRotationBothKeys(t *testing.T) {
	h := start(t, setup{grants: rotatingGrant(false)})
	for _, c := range [][2]string{{consumerKey, "consumer/upstream#1"}, {otherKey, "consumer/upstream#2"}, {consumerKey, "consumer/upstream#1"}} {
		h.assertStatus(h.getAs(c[0], "GET", "/Sessions"), 200, "")
		if last := h.last(); last["key"] != c[1] || last["consumer"] != "consumer" {
			t.Errorf("%v", last)
		}
	}
	h.assertStatus(h.getAs(otherKey, "GET", "/Auth/Keys"), 403, "deny:GET /Auth/**")
	if h.last()["key"] != "consumer/upstream#2" {
		t.Errorf("a refusal after the key matched names it: %v", h.last())
	}
	h.assertStatus(h.getAs(wrongKey, "GET", "/Sessions"), 401, "unknown_token")
	if last := h.last(); last["key"] != nil || last["consumer"] != nil {
		t.Errorf("%v", last)
	}
	text := h.s.Out.String()
	for _, secret := range []string{consumerKey, otherKey, wrongKey, gatewaytest.Digest(consumerKey), gatewaytest.Digest(otherKey)} {
		if p := pieces(secret, text); len(p) != 0 {
			t.Errorf("%s...: %v", secret[:4], p)
		}
	}
}

func TestRotationRetiredKey(t *testing.T) {
	h := start(t, setup{grants: rotatingGrant(true)})
	r := h.getAs(consumerKey, "GET", "/Sessions")
	h.assertStatus(r, 401, "retired")
	h.assertErrorBody(r, "unauthorized")
	if last := h.last(); last["key"] != "consumer/upstream#1" || last["consumer"] != "consumer" || last["decision"] != "deny" {
		t.Errorf("%v", last)
	}
	// retired comes before the route and before expiry
	h.assertStatus(h.getAs(consumerKey, "GET", "/Auth/Keys"), 401, "retired")
	h.clock.set(expires.Add(time.Hour))
	h.assertStatus(h.getAs(consumerKey, "GET", "/Sessions"), 401, "retired")
	h.assertStatus(h.getAs(otherKey, "GET", "/Sessions"), 401, "expired")
	if h.last()["key"] != "consumer/upstream#2" {
		t.Errorf("%v", h.last())
	}
	h.assertNothingForwarded()
	h.clock.set(time.Time{})
	h.assertStatus(h.getAs(otherKey, "GET", "/Sessions"), 200, "")
}

func answerKey(ok string, other []byte) func([]byte) []byte {
	return func(head []byte) []byte {
		if bytes.Contains(head, []byte(`Token="`+ok+`"`)) {
			return gatewaytest.HTTPReply(200, []byte("[]"))
		}
		return other
	}
}

func usedKeys(reqs [][]byte) []string {
	var out []string
	for _, r := range reqs {
		switch {
		case bytes.Contains(r, []byte(`Token="`+upstreamKey+`"`)):
			out = append(out, "current")
		case bytes.Contains(r, []byte(`Token="`+previousKey+`"`)):
			out = append(out, "previous")
		default:
			out = append(out, "none")
		}
	}
	return out
}

func startRetry(t *testing.T, profile []byte, previous string, fields map[string]any) *forms {
	return startForms(t, profile, defaultGrants(), upstreamKey, previous, fields)
}

func (f *forms) sendSDK() gatewaytest.Response {
	return f.send("/Sessions", [2]string{"Authorization", sdkHeader(consumerKey)})
}

func (f *forms) keysUsed(want ...string) {
	f.t.Helper()
	time.Sleep(20 * time.Millisecond)
	if got := strings.Join(usedKeys(f.up.Requests()), ","); got != strings.Join(want, ",") {
		f.t.Errorf("upstream keys %s, want %s", got, strings.Join(want, ","))
	}
	f.up.Clear()
}

func TestRetryStatuses(t *testing.T) {
	for _, c := range []struct {
		statuses     []any
		reply        int
		reason       string
		upstreamKeys []string
	}{
		{nil, 401, "upstream_auth", []string{"current", "previous"}}, {nil, 403, "upstream_auth", []string{"current"}},
		{[]any{403}, 403, "upstream_auth", []string{"current", "previous"}}, {[]any{403}, 401, "upstream_auth", []string{"current"}},
		{[]any{401, 403}, 401, "upstream_auth", []string{"current", "previous"}}, {[]any{401, 403}, 403, "upstream_auth", []string{"current", "previous"}},
		{[]any{401, 403}, 500, "upstream_status", []string{"current"}},
	} {
		profile := profileWith(func(p map[string]any) {
			if c.statuses != nil {
				p["auth_failure_statuses"] = c.statuses
			}
		})
		f := startRetry(t, profile, previousKey, nil)
		f.up.SetReply(gatewaytest.HTTPReply(c.reply, nil))
		f.expect(f.sendSDK(), 502, c.reason)
		f.keysUsed(c.upstreamKeys...)
	}
}

func TestNoRetryAfterFailure(t *testing.T) {
	f := startRetry(t, []byte(profileJSON), previousKey, map[string]any{"timeout_s": 0.5})
	f.up.SetReply([]byte("garbage\r\n\r\n"))
	f.expect(f.sendSDK(), 502, "upstream_error")
	f.keysUsed("current")
	f.up.SetReply(gatewaytest.HTTPReply(401, nil))
	f.up.SetDelay(700 * time.Millisecond)
	f.expect(f.sendSDK(), 504, "upstream_timeout")
	f.keysUsed("current")
}

func TestRetryDeadline(t *testing.T) {
	f := startRetry(t, []byte(profileJSON), previousKey, map[string]any{"timeout_s": 1})
	f.up.SetResponder(func(head []byte) []byte {
		time.Sleep(700 * time.Millisecond)
		return answerKey(previousKey, gatewaytest.HTTPReply(401, nil))(head)
	})
	started := time.Now()
	f.expect(f.sendSDK(), 504, "upstream_timeout")
	if el := time.Since(started); el < 900*time.Millisecond || el > 1300*time.Millisecond {
		t.Errorf("took %v", el)
	}
	f.keysUsed("current", "previous")
}

func TestRetrySlot(t *testing.T) {
	f := startRetry(t, []byte(profileJSON), previousKey, map[string]any{"timeout_s": 5, "in_flight": 1})
	f.up.SetResponder(func(head []byte) []byte {
		time.Sleep(300 * time.Millisecond)
		return answerKey(previousKey, gatewaytest.HTTPReply(401, nil))(head)
	})
	var wg sync.WaitGroup
	var first gatewaytest.Response
	wg.Add(1)
	go func() { defer wg.Done(); first = f.sendSDK() }()
	if !waitFor(func() bool { return len(f.up.Requests()) == 2 }) {
		t.Fatal("no retry")
	}
	if r := f.sendSDK(); r.Status != 503 {
		t.Errorf("during the retry: %d", r.Status)
	}
	if last := f.s.LastLog(); last["reason"] != "busy" || last["key"] != "consumer/upstream#1" || last["upstream_key"] != nil {
		t.Errorf("%v", last)
	}
	wg.Wait()
	if first.Status != 200 {
		t.Errorf("%d", first.Status)
	}
}

func TestRetryOutboundQuery(t *testing.T) {
	profile := profileWith(func(p map[string]any) { p["outbound"] = map[string]any{"form": "query", "param": "apikey"} })
	f := startRetry(t, profile, previousKey, nil)
	f.up.SetResponder(func(head []byte) []byte {
		if bytes.HasPrefix(head, []byte("GET /Sessions?apikey="+previousKey+" ")) {
			return gatewaytest.HTTPReply(200, []byte("[]"))
		}
		return gatewaytest.HTTPReply(401, nil)
	})
	f.expect(f.sendSDK(), 200, nil)
	f.forwarded(f.head("/Sessions?apikey="+upstreamKey, ""), f.head("/Sessions?apikey="+previousKey, ""))
}

func TestRetryLogHidesKeys(t *testing.T) {
	f := startRetry(t, []byte(profileJSON), previousKey, nil)
	f.up.SetResponder(answerKey(previousKey, gatewaytest.HTTPReply(401, nil)))
	f.sendSDK()
	for _, target := range []string{"/x/" + previousKey[3:11], "/Sessions?" + previousKey[10:20] + "=1", "/x/" + upstreamKey[5:13]} {
		f.send(target, [2]string{"Authorization", sdkHeader(consumerKey)})
	}
	f.logOmits(upstreamKey, previousKey, consumerKey)
}
