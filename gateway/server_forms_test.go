package gateway_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
)

func profileWith(edit func(p map[string]any)) []byte {
	var p map[string]any
	if err := json.Unmarshal([]byte(profileJSON), &p); err != nil {
		panic(err)
	}
	edit(p)
	b, err := json.Marshal(p)
	if err != nil {
		panic(err)
	}
	return b
}

func formProfile(inbound, outbound map[string]any) []byte {
	return profileWith(func(p map[string]any) {
		if inbound != nil {
			p["inbound"] = inbound
		}
		if outbound != nil {
			p["outbound"] = outbound
		}
	})
}

var bearerOut = map[string]any{"form": "header", "header": "Authorization", "template": "Bearer {key}"}

type forms struct {
	t    *testing.T
	s    *gatewaytest.Server
	up   *gatewaytest.Upstream
	port int
}

func startForms(t *testing.T, profile []byte, grants []gatewaytest.Grant, key, previous string, fields map[string]any) *forms {
	t.Helper()
	up := gatewaytest.NewUpstream(t)
	if fields == nil {
		fields = map[string]any{"timeout_s": 1}
	}
	inst := gatewaytest.BuildMulti(t, gatewaytest.MultiSpec{Profiles: map[string][]byte{"p": profile},
		Upstreams: []gatewaytest.UpstreamSpec{{ID: "upstream", Profile: "p", Key: key, PreviousKey: previous, Port: up.Port(),
			Grants: grants, Fields: fields}}})
	s := gatewaytest.Start(t, inst, gateway.Options{ClientTimeout: time.Second})
	return &forms{t: t, s: s, up: up, port: s.Port("upstream")}
}

func (f *forms) send(target string, headers ...[2]string) gatewaytest.Response {
	return gatewaytest.Send(f.t, f.port, gatewaytest.Request(target, "GET", "HTTP/1.1", append([][2]string{{"Host", hostHeader}}, headers...), nil))
}

func (f *forms) expect(r gatewaytest.Response, status int, reason any) map[string]any {
	f.t.Helper()
	last := f.s.LastLog()
	if r.Status != status || last["reason"] != reason {
		f.t.Errorf("%d %v, want %d %v", r.Status, last["reason"], status, reason)
	}
	return last
}

func (f *forms) head(target, credential string) string {
	h := "GET " + target + " HTTP/1.1\r\n" + fmt.Sprintf("Host: 127.0.0.1:%d\r\n", f.up.Port())
	if credential != "" {
		h += credential + "\r\n"
	}
	return h + "Accept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
}

func (f *forms) forwarded(heads ...string) {
	f.t.Helper()
	time.Sleep(20 * time.Millisecond)
	got := f.up.Requests()
	f.up.Clear()
	if len(got) != len(heads) {
		f.t.Fatalf("forwarded %d, want %d: %q", len(got), len(heads), got)
	}
	for i := range heads {
		if string(got[i]) != heads[i] {
			f.t.Errorf("forwarded\n%q\nwant\n%q", got[i], heads[i])
		}
	}
}

// logOmits checks that no 8 bytes in a row of any secret reached the log
func (f *forms) logOmits(secrets ...string) {
	f.t.Helper()
	text := f.s.Out.String()
	for _, s := range secrets {
		if p := pieces(s, text); len(p) != 0 {
			f.t.Errorf("%s...: %v", s[:4], p)
		}
	}
}

func TestFormQueryParameter(t *testing.T) {
	grants := []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: []string{"sessions"}},
		{Consumer: "other", Key: otherKey, Routes: []string{"sessions"}}}
	f := startForms(t, formProfile(map[string]any{"form": "query", "param": "token"}, bearerOut), grants, upstreamKey, "", nil)
	k := "token=" + consumerKey
	for _, c := range []struct {
		target   string
		headers  [][2]string
		status   int
		reason   any
		consumer any
	}{
		{"/Sessions?" + k, nil, 200, nil, "consumer"}, {"/Sessions?" + k + "&x=1", nil, 403, "query", "consumer"},
		{"/Sessions?" + k + "&", nil, 403, "query", "consumer"}, {"/Sessions?" + k + "&TOKEN=" + wrongKey, nil, 400, "dup_auth", nil},
		{"/Sessions?" + k + "&AccessKey=1", nil, 400, "credential_form:AccessKey", nil},
		// the parameter decides alone: a valid key of another consumer in a header changes nothing, either way round
		{"/sessions?Token=" + consumerKey, [][2]string{{"Authorization", "Bearer " + otherKey}}, 200, nil, "consumer"},
		{"/Sessions?token=" + wrongKey, [][2]string{{"Authorization", "Bearer " + consumerKey}}, 401, "unknown_token", nil},
		{"/Sessions?token=", [][2]string{{"Authorization", "Bearer " + consumerKey}}, 401, "bad_token", nil},
		{"/Sessions", [][2]string{{"Authorization", "Bearer " + consumerKey}}, 401, "no_token", nil},
		{"/Sessions?" + k, [][2]string{{"X-Example-Token", otherKey}}, 400, "credential_form:X-Example-Token", nil},
	} {
		r := f.send(c.target, c.headers...)
		if last := f.s.LastLog(); r.Status != c.status || last["reason"] != c.reason || last["consumer"] != c.consumer {
			t.Errorf("%s %v: %d %v, want %d %v", c.target, c.headers, r.Status, last, c.status, c.reason)
		}
	}
	// request lines that do not parse are logged without their query
	for _, line := range []string{"GET /Sessions?" + k + "#x HTTP/1.1", "GET //Sessions?" + k + " HTTP/1.1", "GET /Sessions?" + k + "%41 HTTP/1.1",
		"GET /Sessions?" + k + "\x01 HTTP/1.1", "GET /Sessions?" + k + " HTTP/1.1 x"} {
		r := gatewaytest.Send(t, f.port, []byte(line+"\r\nHost: "+hostHeader+"\r\n\r\n"))
		if last := f.expect(r, 400, "syntax"); last["query_keys"] != nil || last["consumer"] != nil {
			t.Errorf("%q: %v", line, last)
		}
	}
	want := f.head("/Sessions", "Authorization: Bearer "+upstreamKey)
	f.forwarded(want, want)
	f.logOmits(consumerKey, otherKey, wrongKey, upstreamKey)
}

func basicValue(user, token string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+token))
}

func noneProfile() []byte {
	return profileWith(func(p map[string]any) {
		p["outbound"] = map[string]any{"form": "none"}
		delete(p, "key_pattern")
	})
}

func TestOutboundNone(t *testing.T) {
	f := startForms(t, noneProfile(), defaultGrants(), "", "", nil)
	if last := f.expect(f.send("/Sessions", [2]string{"Authorization", sdkHeader(consumerKey)}), 200, nil); last["upstream_key"] != nil {
		t.Errorf("%v", last)
	}
	f.forwarded(f.head("/Sessions", ""))
	// an upstream auth failure with nothing to retry with is one request
	f.up.SetReply(gatewaytest.HTTPReply(401, nil))
	if last := f.expect(f.send("/Sessions", [2]string{"Authorization", sdkHeader(consumerKey)}), 502, "upstream_auth"); last["upstream_retry"] != nil {
		t.Errorf("%v", last)
	}
	f.forwarded(f.head("/Sessions", ""))
	f.logOmits(consumerKey)
}

func TestOutboundQuery(t *testing.T) {
	const key = "Throwaway+Key&x=1#frag%41~._-AB/?"
	profile := profileWith(func(p map[string]any) {
		p["outbound"] = map[string]any{"form": "query", "param": "apikey"}
		p["key_pattern"] = "(?s).{16,128}"
	})
	f := startForms(t, profile, defaultGrants(), key, "", nil)
	if last := f.expect(f.send("/Sessions", [2]string{"Authorization", sdkHeader(consumerKey)}), 200, nil); last["upstream_key"] != "current" {
		t.Errorf("%v", last)
	}
	f.forwarded(f.head("/Sessions?apikey=Throwaway%2BKey%26x%3D1%23frag%2541~._-AB%2F%3F", ""))
	f.expect(f.send("/Sessions?apikey=x", [2]string{"Authorization", sdkHeader(consumerKey)}), 403, "query")
	f.forwarded()
	if p := pieces(key, f.s.Out.String()); len(p) != 0 {
		t.Errorf("%v", p)
	}
}

func TestFormsPerUpstream(t *testing.T) {
	upA, upB := gatewaytest.NewUpstream(t), gatewaytest.NewUpstream(t)
	inst := gatewaytest.BuildMulti(t, gatewaytest.MultiSpec{
		Profiles: map[string][]byte{
			"a": formProfile(map[string]any{"form": "header", "header": "X-Example-Key"}, nil),
			"b": formProfile(map[string]any{"form": "basic"}, bearerOut)},
		Upstreams: []gatewaytest.UpstreamSpec{
			{ID: "alpha", Profile: "a", Key: upstreamKey, Port: upA.Port(), Fields: map[string]any{"in_flight": 1, "timeout_s": 5},
				Grants: []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: []string{"sessions"}}}},
			{ID: "beta", Profile: "b", Key: "OtherThrowawayUpstreamKey0123456", Port: upB.Port(),
				Grants: []gatewaytest.Grant{{Consumer: "consumer", Key: otherKey, Username: "consumer", Routes: []string{"sessions"}}}}}})
	s := gatewaytest.Start(t, inst, gateway.Options{ClientTimeout: 5 * time.Second})
	send := func(id string, h [2]string) gatewaytest.Response {
		return gatewaytest.Send(t, s.Port(id), gatewaytest.Request("/Sessions", "GET", "HTTP/1.1", [][2]string{{"Host", hostHeader}, h}, nil))
	}
	for _, c := range []struct {
		id     string
		header [2]string
		status int
		reason any
	}{
		{"alpha", [2]string{"X-Example-Key", consumerKey}, 200, nil}, {"beta", [2]string{"Authorization", basicValue("consumer", otherKey)}, 200, nil},
		{"alpha", [2]string{"X-Example-Key", otherKey}, 401, "unknown_token"},
		{"beta", [2]string{"Authorization", basicValue("consumer", consumerKey)}, 401, "unknown_token"},
		{"beta", [2]string{"X-Example-Key", otherKey}, 401, "no_token"},
		{"alpha", [2]string{"Authorization", basicValue("consumer", consumerKey)}, 401, "no_token"},
	} {
		r := send(c.id, c.header)
		if last := s.LastLog(); r.Status != c.status || last["reason"] != c.reason || last["upstream"] != c.id {
			t.Errorf("%s %v: %d %v", c.id, c.header, r.Status, last)
		}
	}
	upA.Hold()
	done := make(chan int, 1)
	go func() { done <- send("alpha", [2]string{"X-Example-Key", consumerKey}).Status }()
	if !upA.WaitFor(2) {
		t.Fatal("the held request never arrived")
	}
	if r := send("alpha", [2]string{"X-Example-Key", consumerKey}); r.Status != 503 || s.LastLog()["reason"] != "busy" {
		t.Errorf("alpha at its cap: %d %v", r.Status, s.LastLog())
	}
	if r := send("beta", [2]string{"Authorization", basicValue("consumer", otherKey)}); r.Status != 200 {
		t.Errorf("beta beside a busy alpha: %d", r.Status)
	}
	upA.Release()
	if st := <-done; st != 200 {
		t.Errorf("held: %d", st)
	}
}
