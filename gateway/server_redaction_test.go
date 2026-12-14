package gateway_test

import (
	"bytes"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
	"github.com/jamesearl/sigillite/reload"
)

func TestRedactionUsernames(t *testing.T) {
	const configured, presented = "login-name-marker", "intruder-name-marker"
	up := gatewaytest.NewUpstream(t)
	dir := t.TempDir()
	spec := gatewaytest.MultiSpec{Dir: dir, Profiles: map[string][]byte{"p": formProfile(map[string]any{"form": "basic"}, bearerOut)},
		Upstreams: []gatewaytest.UpstreamSpec{{ID: "upstream", Profile: "p", Key: upstreamKey, Port: up.Port(),
			Grants: []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Username: configured, Routes: []string{"sessions"}}}}}}
	path := gatewaytest.WriteMulti(t, spec)
	inst, snap, err := reload.Load(path, config.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	s := gatewaytest.Start(t, inst, gateway.Options{ClientTimeout: time.Second})
	s.G.LogStart(map[string]net.Listener{"upstream": s.Listener("upstream")})
	for _, user := range []string{configured, presented} {
		gatewaytest.Send(t, s.Port("upstream"), gatewaytest.Request("/Sessions", "GET", "HTTP/1.1",
			[][2]string{{"Host", hostHeader}, {"Authorization", basicValue(user, consumerKey)}}, nil))
	}
	spec.Upstreams[0].Grants[0].Keys = []gatewaytest.Key{{N: 1, Key: consumerKey, Retired: true}, {N: 2, Key: otherKey}}
	gatewaytest.WriteMulti(t, spec)
	w := reload.New(path, config.ReadFile, snap, s.G.Reload, s.G.Log)
	w.Poll()
	w.Poll()
	events := map[any]int{}
	for _, l := range s.Logs() {
		events[l["event"]]++
	}
	if events["start"] != 1 || events["reload_ok"] != 1 || events[nil] != 2 {
		t.Fatalf("%v", s.Logs())
	}
	if text := s.Out.String(); strings.Contains(text, "name-marker") {
		t.Errorf("a username in the log: %s", text)
	}
}

func TestRedactionQueryForm(t *testing.T) {
	f := startForms(t, formProfile(map[string]any{"form": "query", "param": "token"}, bearerOut), defaultGrants(), upstreamKey, "", nil)
	for _, target := range []string{"/Sessions?token=" + consumerKey, "/Sessions?token=shortmarker1", "/Sessions?token=" + wrongKey,
		"/Sessions?token=" + consumerKey + "&token=shortmarker2", "/Auth/Keys?token=" + consumerKey, "/Sessions?token=" + consumerKey + "&x=shortmarker3",
		"/Sessions?token=" + consumerKey[:20]} {
		f.send(target)
		last := f.s.LastLog()
		if names, _ := last["query_keys"].([]any); last["path"] != strings.SplitN(target, "?", 2)[0] || len(names) == 0 || names[0] != "token" {
			t.Errorf("%s: %v", target, last)
		}
	}
	text := f.s.Out.String()
	if strings.Contains(text, "shortmarker") || strings.Contains(text, consumerKey[:20]) {
		t.Errorf("a parameter value in the log: %s", text)
	}
	f.logOmits(consumerKey, wrongKey, upstreamKey)
}

func TestRedactionReloadError(t *testing.T) {
	up := gatewaytest.NewUpstream(t)
	dir := t.TempDir()
	spec := gatewaytest.MultiSpec{Dir: dir, Profiles: map[string][]byte{"p": []byte(profileJSON)},
		Upstreams: []gatewaytest.UpstreamSpec{{ID: "upstream", Profile: "p", Key: upstreamKey, Port: up.Port(), Grants: defaultGrants()}}}
	path := gatewaytest.WriteMulti(t, spec)
	inst, snap, err := reload.Load(path, config.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	s := gatewaytest.Start(t, inst, gateway.Options{ClientTimeout: time.Second})
	w := reload.New(path, config.ReadFile, snap, s.G.Reload, s.G.Log)
	good, _ := config.ReadFile(path)
	run := strings.Repeat("Ab1", 12)
	for _, name := range []string{run, "x" + upstreamKey[4:14] + "x"} {
		broken := bytes.Replace(good, []byte(`"profile":"p"`), []byte(`"profile":"`+name+`"`), 1)
		if bytes.Equal(broken, good) {
			t.Fatal("the fixture edit missed")
		}
		gatewaytest.WriteMulti(t, spec)
		w.Poll()
		if err := os.WriteFile(path, broken, 0o600); err != nil {
			t.Fatal(err)
		}
		w.Poll()
		w.Poll()
		last := s.LastLog()
		if last["event"] != "reload_error" || !strings.Contains(last["error"].(string), "unknown profile") ||
			!strings.Contains(last["error"].(string), "<redacted>") {
			t.Errorf("%v", last)
		}
	}
	text := s.Out.String()
	if strings.Contains(text, run[:32]) {
		t.Errorf("the run in %s", text)
	}
	for i := 0; i+8 <= len(upstreamKey); i++ {
		if strings.Contains(text, upstreamKey[i:i+8]) {
			t.Errorf("window %q in %s", upstreamKey[i:i+8], text)
		}
	}
}
