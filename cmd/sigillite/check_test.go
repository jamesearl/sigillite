package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
	"github.com/jamesearl/sigillite/logline"
	"github.com/jamesearl/sigillite/reload"
)

func twoSpec(dir string) gatewaytest.MultiSpec {
	return gatewaytest.MultiSpec{Dir: dir, Profiles: map[string][]byte{"p": []byte(profileJSON)},
		Upstreams: []gatewaytest.UpstreamSpec{
			{ID: "alpha", Profile: "p", Key: upstreamKey, Port: 1, Grants: []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: []string{"sessions"}}}},
			{ID: "beta", Profile: "p", Key: upstreamKey, Port: 2, Grants: []gatewaytest.Grant{{Consumer: "consumer", Key: otherKey, Routes: []string{"sessions"}}}}}}
}

func checkLine(t *testing.T, args ...string) (int, map[string]any, string) {
	t.Helper()
	code, out, errs := runIn(append([]string{"check"}, args...)...)
	var rec map[string]any
	if out != "" {
		if err := json.Unmarshal([]byte(out), &rec); err != nil || strings.Count(out, "\n") != 1 {
			t.Fatalf("%q", out)
		}
	}
	return code, rec, errs
}

func TestCheckWithoutRunning(t *testing.T) {
	code, rec, errs := checkLine(t, "--config", gatewaytest.WriteMulti(t, twoSpec(t.TempDir())))
	note, _ := rec["listeners"].(string)
	if code != 0 || errs != "" || rec["event"] != "config_ok" || !strings.Contains(note, "not compared") || !strings.Contains(note, "--running") {
		t.Errorf("%d %v %q", code, rec, errs)
	}
	if _, ok := rec["restart_needed"]; ok {
		t.Errorf("%v", rec)
	}
}

func TestCheckRunning(t *testing.T) {
	runningDir := t.TempDir()
	running := gatewaytest.WriteMulti(t, twoSpec(runningDir))
	third := gatewaytest.UpstreamSpec{ID: "gamma", Profile: "p", Key: upstreamKey, Port: 3,
		Grants: []gatewaytest.Grant{{Consumer: "consumer", Key: gatewaytest.FakeKey("sigillite throwaway gamma key"), Routes: []string{"sessions"}}}}
	for _, c := range []struct {
		name string
		edit func(s *gatewaytest.MultiSpec)
		want []string
	}{
		{"a grant emptied", func(s *gatewaytest.MultiSpec) { s.Upstreams[1].Grants = nil }, []string{}},
		{"removed", func(s *gatewaytest.MultiSpec) { s.Upstreams = s.Upstreams[:1] }, []string{"removed:beta"}},
		{"added", func(s *gatewaytest.MultiSpec) { s.Upstreams = append(s.Upstreams, third) }, []string{"added:gamma"}},
		{"moved", func(s *gatewaytest.MultiSpec) { s.Upstreams[1].Fields = map[string]any{"listen_port": 10007} }, []string{"moved:beta"}},
		{"renamed", func(s *gatewaytest.MultiSpec) { s.Upstreams[1].ID = "gamma" }, []string{"added:gamma", "removed:beta"}},
	} {
		next := twoSpec(t.TempDir())
		c.edit(&next)
		path := gatewaytest.WriteMulti(t, next)
		code, rec, errs := checkLine(t, "--config", path, "--running", running)
		got, ok := rec["restart_needed"].([]any)
		if code != 0 || errs != "" || !ok || fmt.Sprint(got) != fmt.Sprint(c.want) || rec["listeners"] != nil {
			t.Errorf("%s: %d %v %q", c.name, code, rec, errs)
		}
		// the gateway serving the running config reloads the checked one to the same list
		g := gateway.New(gatewaytest.BuildMulti(t, twoSpec(t.TempDir())), gateway.Options{Out: &gatewaytest.Buffer{}})
		inst, _, err := reload.Load(path, config.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		if pending := g.Reload(inst); !reflect.DeepEqual(pending, c.want) {
			t.Errorf("%s: the gateway's reload %q, check %v", c.name, pending, got)
		}
		// and the watcher logs it in reload_ok
		var buf gatewaytest.Buffer
		w := reload.New(path, config.ReadFile, reload.Snapshot{}, g.Reload, logline.NewLogger(&buf, logline.NewScrubber(nil)).Write)
		w.Poll()
		w.Poll()
		if lines := buf.Lines(t); len(lines) != 1 || lines[0]["event"] != "reload_ok" || fmt.Sprint(lines[0]["restart_needed"]) != fmt.Sprint(c.want) {
			t.Errorf("%s: %v", c.name, lines)
		}
	}
}

// the running config is read for its listeners only: its secret files may have changed or gone since it started
func TestCheckRunningListenersOnly(t *testing.T) {
	runningDir := t.TempDir()
	running := gatewaytest.WriteMulti(t, twoSpec(runningDir))
	for _, name := range []string{"consumer.beta.1.sha256", "beta.key", "p.profile.json"} {
		os.Remove(filepath.Join(runningDir, name))
	}
	next := twoSpec(t.TempDir())
	next.Upstreams = next.Upstreams[:1]
	code, rec, errs := checkLine(t, "--config", gatewaytest.WriteMulti(t, next), "--running", running)
	if code != 0 || errs != "" || fmt.Sprint(rec["restart_needed"]) != "[removed:beta]" {
		t.Errorf("%d %v %q", code, rec, errs)
	}
}

func TestCheckRunningFaults(t *testing.T) {
	path := gatewaytest.WriteMulti(t, twoSpec(t.TempDir()))
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"listen_host": "0.0.0.0", "upstreams": [{"id": "a"}]}`), 0o600)
	for name, args := range map[string][]string{
		"absent":    {"--config", path, "--running", filepath.Join(t.TempDir(), "absent.json")},
		"malformed": {"--config", path, "--running", bad},
	} {
		code, rec, errs := checkLine(t, args...)
		var e map[string]any
		if code != 2 || rec != nil || json.Unmarshal([]byte(errs), &e) != nil || e["event"] != "config_error" ||
			!strings.HasPrefix(fmt.Sprint(e["error"]), "running config: ") {
			t.Errorf("%s: %d %v %q", name, code, rec, errs)
		}
	}
	// the checked config's own fault comes first
	s := twoSpec(t.TempDir())
	s.Upstreams[0].Key = "Throwaway UpstreamKey0123456789"
	code, _, errs := checkLine(t, "--config", gatewaytest.WriteMulti(t, s), "--running", bad)
	if code != 2 || strings.Contains(errs, "running config") || !strings.Contains(errs, "key_file") {
		t.Errorf("%d %q", code, errs)
	}
}
