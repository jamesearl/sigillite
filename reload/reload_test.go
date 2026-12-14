package reload_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
	"github.com/jamesearl/sigillite/logline"
	"github.com/jamesearl/sigillite/reload"
)

const profileJSON = `{"name": "example-1", "path_case": "insensitive", "key_pattern": "[A-Za-z0-9]{16,128}",
  "inbound": {"form": "scheme_params", "header": "Authorization", "scheme": "Example", "param": "Token"},
  "refuse": {"headers": ["X-Example-Token"], "query": ["AccessKey"]},
  "outbound": {"form": "header", "header": "Authorization", "template": "Example Token=\"{key}\""},
  "deny": ["GET /Auth/**"],
  "routes": {"sessions": {"method": "GET", "path": "/Sessions"}}}`

const (
	upstreamKey = "ThrowawayUpstreamKey0123456789ab"
	nextKey     = "ThrowawayNextUpstreamKey01234567"
)

var (
	keyOne = gatewaytest.FakeKey("sigillite throwaway consumer key")
	keyTwo = gatewaytest.FakeKey("sigillite throwaway other key")
)

// spec is one upstream whose consumer holds keyOne, and keyTwo as key #2 when rotating
func spec(dir string, port int, key string, rotating, retireFirst bool) gatewaytest.MultiSpec {
	g := gatewaytest.Grant{Consumer: "consumer", Key: keyOne, Routes: []string{"sessions"}}
	if rotating {
		g.Keys = []gatewaytest.Key{{N: 1, Key: keyOne, Retired: retireFirst}, {N: 2, Key: keyTwo}}
	}
	return gatewaytest.MultiSpec{Dir: dir, Profiles: map[string][]byte{"p": []byte(profileJSON)},
		Upstreams: []gatewaytest.UpstreamSpec{{ID: "upstream", Profile: "p", Key: key, Port: port, Grants: []gatewaytest.Grant{g}}}}
}

type rig struct {
	t       *testing.T
	dir     string
	path    string
	w       *reload.Watcher
	mu      sync.Mutex
	applied []*config.Instance
	pending []string
	out     *gatewaytest.Buffer
	log     *logline.Logger
}

func newRig(t *testing.T, s gatewaytest.MultiSpec) *rig {
	r := &rig{t: t, dir: s.Dir, out: &gatewaytest.Buffer{}}
	r.path = gatewaytest.WriteMulti(t, s)
	inst, snap, err := reload.Load(r.path, config.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	r.log = logline.NewLogger(r.out, logline.NewScrubber([]string{inst.Upstreams[0].Key}))
	r.w = reload.New(r.path, config.ReadFile, snap, r.apply, r.log.Write)
	return r
}

func (r *rig) apply(inst *config.Instance) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.applied = append(r.applied, inst)
	return r.pending
}

func (r *rig) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.applied)
}

func (r *rig) last() *config.Instance {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.applied) == 0 {
		r.t.Fatal("nothing applied")
	}
	return r.applied[len(r.applied)-1]
}

func (r *rig) lines() []map[string]any { return r.out.Lines(r.t) }

func (r *rig) poll(n int) {
	for i := 0; i < n; i++ {
		r.w.Poll()
	}
}

func (r *rig) expect(applied, lines int) {
	r.t.Helper()
	if r.count() != applied || len(r.lines()) != lines {
		r.t.Errorf("applied %d, want %d; lines %v, want %d", r.count(), applied, r.lines(), lines)
	}
}

func (r *rig) write(name string, data []byte) {
	if err := os.WriteFile(filepath.Join(r.dir, name), data, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) read(name string) []byte {
	data, err := os.ReadFile(filepath.Join(r.dir, name))
	if err != nil {
		r.t.Fatal(err)
	}
	return data
}

func labels(inst *config.Instance) string {
	var out []string
	for _, u := range inst.Upstreams {
		for _, g := range u.Grants {
			for _, k := range g.Keys {
				out = append(out, fmt.Sprintf("%s:%v", k.Label, k.Retired))
			}
		}
	}
	return strings.Join(out, ",")
}

func TestApplyAfterSettle(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, spec(dir, 1, upstreamKey, false, false))
	gatewaytest.WriteMulti(t, spec(dir, 1, nextKey, true, true))
	r.poll(1)
	r.expect(0, 0)
	r.poll(1)
	r.expect(1, 1)
	if got := labels(r.last()); got != "consumer/upstream#1:true,consumer/upstream#2:false" || r.last().Upstreams[0].Key != nextKey {
		t.Errorf("%s %q", got, r.last().Upstreams[0].Key)
	}
	ok := r.lines()[0]
	for k, v := range map[string]any{"event": "reload_ok", "upstreams": []any{"upstream"}, "grants": 1.0, "keys": 2.0,
		"labels": []any{"consumer/upstream#1", "consumer/upstream#2"}, "retired": []any{"consumer/upstream#1"},
		"previous_upstream_keys": []any{}, "restart_needed": []any{}} {
		if fmt.Sprint(ok[k]) != fmt.Sprint(v) {
			t.Errorf("%s: %v, want %v", k, ok[k], v)
		}
	}
	if len(ok) != 9 {
		t.Errorf("%v", ok)
	}
	r.poll(4)
	r.expect(1, 1)
	// what apply returns goes into the reload_ok line as restart_needed. the set is live anyway, so it is applied once
	r.pending = []string{"added:gamma", "removed:beta"}
	gatewaytest.WriteMulti(t, spec(dir, 1, upstreamKey, true, false))
	r.poll(6)
	r.expect(2, 2)
	if e := r.lines()[1]; e["event"] != "reload_ok" || fmt.Sprint(e["restart_needed"]) != "[added:gamma removed:beta]" {
		t.Errorf("%v", e)
	}
}

// the error is logged once, however many polls pass
func TestInvalidChangeKeepsLastGood(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, spec(dir, 1, upstreamKey, false, false))
	good := r.read("config.json")
	broken := bytes.Replace(good, []byte(`"listen_host"`), []byte(`"listen_hots"`), 1)
	r.write("config.json", broken)
	r.poll(2)
	r.expect(0, 1)
	e := r.lines()[0]
	if e["event"] != "reload_error" || !strings.Contains(fmt.Sprint(e["error"]), `missing "listen_host"`) || e["kept"] != "last_good" {
		t.Errorf("%v", e)
	}
	r.poll(5)
	r.expect(0, 1)
	// restoring the live files logs nothing. then the same broken files are reported a second time
	r.write("config.json", good)
	r.poll(2)
	r.expect(0, 1)
	r.write("config.json", broken)
	r.poll(2)
	r.expect(0, 2)
	gatewaytest.WriteMulti(t, spec(dir, 1, upstreamKey, true, false))
	r.poll(2)
	r.expect(1, 3)
	if r.lines()[2]["event"] != "reload_ok" {
		t.Errorf("%v", r.lines()[2])
	}
	// a refused set is reported again when it comes back after an apply
	r.write("config.json", broken)
	r.poll(2)
	r.expect(1, 4)
	if e := r.lines()[3]; e["event"] != "reload_error" {
		t.Errorf("%v", e)
	}
}

func TestReloadErrorHidesSecrets(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, spec(dir, 1, upstreamKey, false, false))
	for name, data := range map[string]string{"upstream.key": "Throwaway UpstreamKey0123456789", "consumer.upstream.1.sha256": strings.ToUpper(gatewaytest.Digest(keyOne))} {
		before := r.read(name)
		r.write(name, []byte(data))
		r.poll(2)
		r.write(name, before)
		r.poll(1)
	}
	r.expect(0, 2)
	text := r.out.String()
	if strings.Contains(text, "UpstreamKey0123") || strings.Contains(strings.ToLower(text), gatewaytest.Digest(keyOne)[:16]) {
		t.Errorf("%s", text)
	}
	for _, l := range r.lines() {
		if l["event"] != "reload_error" || !strings.Contains(fmt.Sprint(l["error"]), "malformed") {
			t.Errorf("%v", l)
		}
	}
}

// the watcher waits for the rest of a half-written config, or of a key file cut short at a length its pattern still
// accepts
func TestSkipPartialWrite(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, spec(dir, 1, upstreamKey, false, false))
	gatewaytest.WriteMulti(t, spec(dir, 1, upstreamKey, true, false))
	digest := "consumer.upstream.2.sha256"
	// a writer that truncates first leaves the file empty or cut short. only the whole file is applied, and nothing is
	// reported on the way
	for _, c := range []struct {
		name string
		size int
	}{{"config.json", len(r.read("config.json")) / 2}, {digest, 32}, {digest, 0}, {digest, 64}, {digest, 1}} {
		full := r.read(c.name)
		r.write(c.name, full[:c.size])
		r.poll(1)
		r.write(c.name, full)
		r.poll(1)
	}
	r.expect(0, 0)
	r.poll(1)
	r.expect(1, 1)
	if got := r.last().Upstreams[0].Grants[0].Keys[1].Digest; got != gatewaytest.Digest(keyTwo) {
		t.Errorf("%s", got)
	}
	r.write("upstream.key", []byte(nextKey[:20]))
	r.poll(1)
	r.write("upstream.key", []byte(nextKey+"\n"))
	r.poll(3)
	r.expect(2, 2)
	if got := r.last().Upstreams[0].Key; got != nextKey {
		t.Errorf("applied %q", got)
	}
}

func TestChangeSameSizeAndTime(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, spec(dir, 1, upstreamKey, false, false))
	name := filepath.Join(dir, "upstream.key")
	info, _ := os.Stat(name)
	r.write("upstream.key", []byte(nextKey+"\n"))
	os.Chtimes(name, info.ModTime(), info.ModTime())
	if now, _ := os.Stat(name); now.Size() != info.Size() || !now.ModTime().Equal(info.ModTime()) {
		t.Fatal("the fixture changed size or time")
	}
	r.poll(2)
	r.expect(1, 1)
	if r.last().Upstreams[0].Key != nextKey {
		t.Errorf("%q", r.last().Upstreams[0].Key)
	}
}

func TestSummaryCountsAndLabels(t *testing.T) {
	s := gatewaytest.MultiSpec{Profiles: map[string][]byte{"p": []byte(profileJSON)},
		Upstreams: []gatewaytest.UpstreamSpec{
			{ID: "alpha", Profile: "p", Key: upstreamKey, PreviousKey: nextKey, Port: 1, Grants: []gatewaytest.Grant{
				{Consumer: "one", Routes: []string{"sessions"}, Keys: []gatewaytest.Key{{N: 3, Key: keyOne, Retired: true}, {N: 4, Key: keyTwo}}}}},
			{ID: "beta", Profile: "p", Key: upstreamKey, Port: 2, Grants: []gatewaytest.Grant{
				{Consumer: "two", Key: gatewaytest.FakeKey("sigillite throwaway third key"), Routes: []string{"sessions"}}}}}}
	inst := gatewaytest.BuildMulti(t, s)
	out := &gatewaytest.Buffer{}
	logline.NewLogger(out, logline.NewScrubber(nil)).Write(reload.Summary(logline.New(), inst))
	got := out.Lines(t)[0]
	want := map[string]any{"upstreams": []any{"alpha", "beta"}, "grants": 2.0, "keys": 3.0,
		"labels": []any{"one/alpha#3", "one/alpha#4", "two/beta#1"}, "retired": []any{"one/alpha#3"},
		"previous_upstream_keys": []any{"alpha"}}
	if len(got) != len(want) {
		t.Errorf("%v", got)
	}
	for k, v := range want {
		if fmt.Sprint(got[k]) != fmt.Sprint(v) {
			t.Errorf("%s: %v", k, got[k])
		}
	}
	for _, secret := range []string{upstreamKey, nextKey, keyOne, gatewaytest.Digest(keyOne)} {
		if strings.Contains(out.String(), secret) {
			t.Errorf("secret in %s", out.String())
		}
	}
}

func TestRunCancel(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, spec(dir, 1, upstreamKey, false, false))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.w.Run(ctx, 10*time.Millisecond); close(done) }()
	gatewaytest.WriteMulti(t, spec(dir, 1, upstreamKey, true, false))
	deadline := time.Now().Add(gatewaytest.Step)
	for time.Now().Before(deadline) && r.count() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(gatewaytest.Step):
		t.Fatal("Run kept going")
	}
	r.expect(1, 1)
}

// the watcher runs with a real gateway. an added upstream is applied except for its listener, which reload_ok lists
// as needing a restart. then requests race file rewrites and polls. run with -race
func TestWatcherAndGatewayUnderLoad(t *testing.T) {
	up := gatewaytest.NewUpstream(t)
	dir := t.TempDir()
	path := gatewaytest.WriteMulti(t, spec(dir, up.Port(), upstreamKey, false, false))
	inst, snap, err := reload.Load(path, config.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	s := gatewaytest.Start(t, inst, gateway.Options{ClientTimeout: 5 * time.Second})
	w := reload.New(path, config.ReadFile, snap, s.G.Reload, s.G.Log)
	get := func(key string) int {
		return gatewaytest.Send(t, s.Port("upstream"), gatewaytest.Request("/Sessions", "GET", "HTTP/1.1",
			[][2]string{{"Host", "gateway.test"}, {"Authorization", `Example Token="` + key + `"`}}, nil)).Status
	}
	added := spec(dir, up.Port(), upstreamKey, false, false)
	added.Upstreams = append(added.Upstreams, gatewaytest.UpstreamSpec{ID: "second", Profile: "p", Key: nextKey, Port: up.Port(),
		Grants: []gatewaytest.Grant{{Consumer: "consumer", Key: keyTwo, Routes: []string{"sessions"}}}})
	gatewaytest.WriteMulti(t, added)
	w.Poll()
	w.Poll()
	if e := s.LastLog(); e["event"] != "reload_ok" || fmt.Sprint(e["restart_needed"]) != "[added:second]" {
		t.Errorf("%v", e)
	}
	if st := get(keyOne); st != 200 {
		t.Errorf("after the reload that waits for a restart: %d", st)
	}
	var bad atomic.Int32
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if st := get([]string{keyOne, keyTwo}[i%2]); st != 200 && st != 401 {
					bad.Add(1)
				}
			}
		}(i)
	}
	for i := 0; i < 20; i++ {
		gatewaytest.WriteMulti(t, spec(dir, up.Port(), []string{upstreamKey, nextKey}[i%2], true, i%2 == 0))
		w.Poll()
		w.Poll()
	}
	close(stop)
	wg.Wait()
	if bad.Load() != 0 {
		t.Errorf("%d answers other than 200 or 401", bad.Load())
	}
	oks := 0
	for _, l := range s.Logs() {
		if l["event"] == "reload_ok" {
			oks++
		}
	}
	// one for the added upstream, then the 20 rewrites
	if oks != 21 {
		t.Errorf("%d reloads", oks)
	}
	// the last rewrite left key #1 live and the second upstream key in place
	if st := get(keyOne); st != 200 {
		t.Errorf("%d", st)
	}
	reqs := up.Requests()
	if !bytes.Contains(reqs[len(reqs)-1], []byte(nextKey)) {
		t.Errorf("%q", reqs[len(reqs)-1])
	}
	if strings.Contains(s.Out.String(), nextKey[:16]) || strings.Contains(s.Out.String(), keyOne) {
		t.Error("a key in the log")
	}
}

func TestUnnamedFilesIgnored(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, spec(dir, 1, upstreamKey, false, false))
	r.write("unrelated.key", []byte(nextKey))
	r.write("consumer.upstream.2.sha256", []byte(gatewaytest.Digest(keyTwo)))
	r.poll(3)
	r.expect(0, 0)
}

func TestUnreadableShapes(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, spec(dir, 1, upstreamKey, false, false))
	for i, c := range []struct {
		name, errorText string
		change          func(path string, data []byte) error
	}{
		{"p.profile.json", "profile p: unreadable", func(path string, data []byte) error {
			return os.WriteFile(path, append(data, bytes.Repeat([]byte(" "), 1<<20)...), 0o600)
		}},
		{"p.profile.json", "profile p: unreadable", func(path string, _ []byte) error { return os.Mkdir(path, 0o700) }},
		{"upstream.key", "key_file: unreadable", func(path string, _ []byte) error { return os.Symlink("/dev/zero", path) }},
	} {
		path, before := filepath.Join(dir, c.name), r.read(c.name)
		os.Remove(path)
		if err := c.change(path, before); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		r.poll(4)
		if el := time.Since(started); el > 2*time.Second {
			t.Errorf("%d: four polls took %v", i, el)
		}
		os.Remove(path)
		r.write(c.name, before)
		r.poll(2)
		r.expect(0, i+1)
		if e := r.lines()[i]; e["event"] != "reload_error" || !strings.Contains(fmt.Sprint(e["error"]), c.errorText) {
			t.Errorf("%d: %v", i, e)
		}
	}
}
