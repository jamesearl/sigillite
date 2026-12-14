package gateway_test

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gatewaytest"
)

func TestRetryLog(t *testing.T) {
	f := startRetry(t, []byte(profileJSON), previousKey, nil)
	f.up.SetResponder(answerKey(previousKey, gatewaytest.HTTPReply(401, nil)))
	for _, c := range []struct {
		status          int
		reason          any
		key, retry      any
		upstreamStatus  int
		responder       func([]byte) []byte
		keysSentInOrder []string
	}{
		{200, nil, "previous", "current", 200, nil, []string{"current", "previous"}},
		{200, nil, "previous", nil, 200, nil, []string{"previous"}},
		{200, nil, "current", "previous", 200, answerKey(upstreamKey, gatewaytest.HTTPReply(401, nil)), []string{"previous", "current"}},
		{502, "upstream_auth", "previous", "current", 401, func([]byte) []byte { return gatewaytest.HTTPReply(401, nil) },
			[]string{"current", "previous"}},
		{502, "upstream_status", "current", nil, 500, func([]byte) []byte { return gatewaytest.HTTPReply(500, nil) }, []string{"current"}},
	} {
		if c.responder != nil {
			f.up.SetResponder(c.responder)
		}
		last := f.expect(f.sendSDK(), c.status, c.reason)
		assertFields(t, last)
		if last["upstream_key"] != c.key || last["upstream_retry"] != c.retry || jsonNumber(last["upstream_status"]) != c.upstreamStatus {
			t.Errorf("%v", last)
		}
		time.Sleep(20 * time.Millisecond)
		reqs := f.up.Requests()
		if len(reqs) == 2 {
			a := bytes.ReplaceAll(reqs[0], []byte(upstreamKey), []byte("KEY"))
			b := bytes.ReplaceAll(reqs[1], []byte(previousKey), []byte("KEY"))
			if c.keysSentInOrder[0] == "previous" {
				a = bytes.ReplaceAll(reqs[0], []byte(previousKey), []byte("KEY"))
				b = bytes.ReplaceAll(reqs[1], []byte(upstreamKey), []byte("KEY"))
			}
			if !bytes.Equal(a, b) {
				t.Errorf("the retry differs:\n%q\n%q", reqs[0], reqs[1])
			}
		}
		f.keysUsed(c.keysSentInOrder...)
	}
	f.send("/Auth/Keys", [2]string{"Authorization", sdkHeader(consumerKey)})
	if last := f.s.LastLog(); last["upstream_key"] != nil || last["upstream_retry"] != nil {
		t.Errorf("%v", last)
	}
	f.logOmits(upstreamKey, previousKey, consumerKey)
}

// the key that worked is preferred only within one loaded state: a reload starts again from the current key
func TestRetryPreferenceReload(t *testing.T) {
	f := startRetry(t, []byte(profileJSON), previousKey, nil)
	f.up.SetResponder(answerKey(previousKey, gatewaytest.HTTPReply(401, nil)))
	f.expect(f.sendSDK(), 200, nil)
	f.keysUsed("current", "previous")
	f.expect(f.sendSDK(), 200, nil)
	f.keysUsed("previous")
	same := gatewaytest.BuildMulti(t, gatewaytest.MultiSpec{Profiles: map[string][]byte{"p": []byte(profileJSON)},
		Upstreams: []gatewaytest.UpstreamSpec{{ID: "upstream", Profile: "p", Key: upstreamKey, PreviousKey: previousKey, Port: f.up.Port(),
			Grants: defaultGrants(), Fields: map[string]any{"timeout_s": 1}}}})
	if pending := f.s.G.Reload(same); len(pending) != 0 {
		t.Fatal(pending)
	}
	if last := f.expect(f.sendSDK(), 200, nil); last["upstream_retry"] != "current" {
		t.Errorf("%v", last)
	}
	f.keysUsed("current", "previous")
	f.expect(f.sendSDK(), 200, nil)
	f.keysUsed("previous")
}

func TestRetryConcurrent(t *testing.T) {
	f := startRetry(t, []byte(profileJSON), previousKey, map[string]any{"timeout_s": 5, "in_flight": 8})
	f.up.SetResponder(func([]byte) []byte {
		time.Sleep(30 * time.Millisecond)
		return gatewaytest.HTTPReply(401, nil)
	})
	var wg sync.WaitGroup
	statuses := make([]int, 8)
	for i := range statuses {
		wg.Add(1)
		go func() { defer wg.Done(); statuses[i] = f.sendSDK().Status }()
	}
	wg.Wait()
	time.Sleep(50 * time.Millisecond)
	for _, s := range statuses {
		if s != 502 {
			t.Errorf("%v", statuses)
			break
		}
	}
	if n := len(f.up.Requests()); n != 16 {
		t.Errorf("%d upstream requests", n)
	}
	for _, l := range f.s.Logs() {
		if l["reason"] != "upstream_auth" || l["upstream_retry"] == nil {
			t.Errorf("%v", l)
		}
	}
}
