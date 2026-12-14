package reload_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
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

// projection writes payloads into a volume the way the kubelet's atomic writer does, see Write in kubernetes
// pkg/volume/util/atomic_writer.go. an unchanged payload writes nothing. after, if set, runs after steps 6 and 8 to
// 12 of Write
type projection struct {
	t     *testing.T
	mount string
	mode  os.FileMode
	after func(step int)
}

func (p *projection) step(n int) {
	if p.after != nil {
		p.after(n)
	}
}

func (p *projection) write(payload map[string][]byte) {
	t := p.t
	t.Helper()
	data := filepath.Join(p.mount, "..data")
	oldTs, err := os.Readlink(data)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var dropped []string
	write := true
	if oldTs != "" {
		entries, err := os.ReadDir(filepath.Join(p.mount, oldTs))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if _, ok := payload[e.Name()]; !ok {
				dropped = append(dropped, e.Name())
			}
		}
		same := true
		for name, content := range payload {
			got, err := os.ReadFile(filepath.Join(p.mount, oldTs, name))
			same = same && err == nil && bytes.Equal(got, content)
		}
		if same && len(dropped) == 0 {
			write, oldTs = false, ""
		}
	}
	if write {
		ts, err := os.MkdirTemp(p.mount, time.Now().UTC().Format("..2006_01_02_15_04_05."))
		if err != nil {
			t.Fatal(err)
		}
		os.Chmod(ts, 0o755)
		for name, content := range payload {
			full := filepath.Join(ts, name)
			if err := os.WriteFile(full, content, p.mode); err != nil {
				t.Fatal(err)
			}
			os.Chmod(full, p.mode)
		}
		p.step(6)
		tmp := filepath.Join(p.mount, "..data_tmp")
		if err := os.Symlink(filepath.Base(ts), tmp); err != nil {
			t.Fatal(err)
		}
		p.step(8)
		if err := os.Rename(tmp, data); err != nil {
			t.Fatal(err)
		}
		p.step(9)
	}
	for name := range payload {
		visible := filepath.Join(p.mount, name)
		if _, err := os.Readlink(visible); os.IsNotExist(err) {
			if err := os.Symlink(filepath.Join("..data", name), visible); err != nil {
				t.Fatal(err)
			}
		}
	}
	p.step(10)
	for _, name := range dropped {
		if err := os.Remove(filepath.Join(p.mount, name)); err != nil {
			t.Fatal(err)
		}
	}
	p.step(11)
	if oldTs != "" {
		if err := os.RemoveAll(filepath.Join(p.mount, oldTs)); err != nil {
			t.Fatal(err)
		}
	}
	p.step(12)
}

// render returns the files of s by name, with the config's paths pointing at mountOf(name)/name
func render(t *testing.T, s gatewaytest.MultiSpec, mountOf func(name string) string) map[string][]byte {
	t.Helper()
	stage := t.TempDir()
	s.Dir = stage
	gatewaytest.WriteMulti(t, s)
	entries, err := os.ReadDir(stage)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(stage, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = data
	}
	cfg := out["config.json"]
	for name := range out {
		cfg = bytes.ReplaceAll(cfg, []byte(`"`+filepath.Join(stage, name)+`"`), []byte(`"`+filepath.Join(mountOf(name), name)+`"`))
	}
	if bytes.Contains(cfg, []byte(stage)) {
		t.Fatalf("a staged path left in %s", cfg)
	}
	out["config.json"] = cfg
	return out
}

func pick(payload map[string][]byte, keep func(name string) bool) map[string][]byte {
	out := map[string][]byte{}
	for name, data := range payload {
		if keep(name) {
			out[name] = data
		}
	}
	return out
}

func isConfigMapFile(name string) bool { return strings.HasSuffix(name, ".json") }

func kubeRig(t *testing.T, path string, read config.Reader) *rig {
	t.Helper()
	inst, snap, err := reload.Load(path, read)
	if err != nil {
		t.Fatalf("%v", err)
	}
	r := &rig{t: t, path: path, out: &gatewaytest.Buffer{}}
	r.log = logline.NewLogger(r.out, logline.NewScrubber([]string{inst.Upstreams[0].Key}))
	r.w = reload.New(path, read, snap, r.apply, r.log.Write)
	return r
}

var tsDirRE = regexp.MustCompile(`\A\.\.[0-9]{4}_[0-9]{2}_[0-9]{2}_[0-9]{2}_[0-9]{2}_[0-9]{2}\.[0-9]+\z`)

// the mount holds one timestamped directory of mode 0755, a relative ..data link to it and a relative link through
// ..data for every file. no ..data_tmp is left
func TestProjectionShape(t *testing.T) {
	mount := t.TempDir()
	p := &projection{t: t, mount: mount, mode: 0o644}
	v1 := render(t, spec("", 1, upstreamKey, false, false), func(string) string { return mount })
	p.write(v1)
	p.write(render(t, spec("", 1, nextKey, true, true), func(string) string { return mount }))
	entries, _ := os.ReadDir(mount)
	var dirs []string
	for _, e := range entries {
		info, _ := os.Lstat(filepath.Join(mount, e.Name()))
		switch {
		case info.IsDir():
			dirs = append(dirs, e.Name())
			if !tsDirRE.MatchString(e.Name()) || info.Mode().Perm() != 0o755 {
				t.Errorf("%s %v", e.Name(), info.Mode())
			}
		case e.Name() == "..data":
			if target, _ := os.Readlink(filepath.Join(mount, e.Name())); !tsDirRE.MatchString(target) {
				t.Errorf("..data -> %s", target)
			}
		default:
			target, err := os.Readlink(filepath.Join(mount, e.Name()))
			if err != nil || target != filepath.Join("..data", e.Name()) {
				t.Errorf("%s -> %q %v", e.Name(), target, err)
			}
			if real, err := os.Stat(filepath.Join(mount, e.Name())); err != nil || real.Mode().Perm() != 0o644 || !real.Mode().IsRegular() {
				t.Errorf("%s: %v %v", e.Name(), real, err)
			}
		}
	}
	if len(dirs) != 1 || len(entries) != 1+1+len(v1)+1 {
		t.Errorf("%v", entries)
	}
	// an unchanged payload makes no new directory
	before, _ := os.Readlink(filepath.Join(mount, "..data"))
	p.write(render(t, spec("", 1, nextKey, true, true), func(string) string { return mount }))
	if after, _ := os.Readlink(filepath.Join(mount, "..data")); after != before {
		t.Errorf("%s then %s", before, after)
	}
}

// the link for a new name comes after the swap, so one poll sees a config naming a missing file. that set never
// settles and nothing is reported. the whole new set is applied once
func TestKubeletRotation(t *testing.T) {
	mount := t.TempDir()
	at := func(string) string { return mount }
	p := &projection{t: t, mount: mount, mode: 0o400}
	p.write(render(t, spec("", 1, upstreamKey, false, false), at))
	r := kubeRig(t, filepath.Join(mount, "config.json"), config.ReadFile)
	applied := map[int]int{}
	p.after = func(step int) {
		r.w.Poll()
		applied[step] = r.count()
	}
	p.write(render(t, spec("", 1, nextKey, true, true), at))
	r.poll(3)
	r.expect(1, 1)
	if applied[9] != 0 || applied[12] != 1 {
		t.Errorf("applied by step: %v", applied)
	}
	if got := labels(r.last()); got != "consumer/upstream#1:true,consumer/upstream#2:false" || r.last().Upstreams[0].Key != nextKey {
		t.Errorf("%s %q", got, r.last().Upstreams[0].Key)
	}
	// the next projection drops key #1. its link dangles from the swap until step 11, and the set without it is
	// applied once
	next := spec("", 1, nextKey, true, false)
	next.Upstreams[0].Grants[0].Keys = next.Upstreams[0].Grants[0].Keys[1:]
	payload := render(t, next, at)
	if _, ok := payload["consumer.upstream.1.sha256"]; ok {
		t.Fatal("the fixture still projects key #1")
	}
	p.write(payload)
	r.poll(3)
	r.expect(2, 2)
	if got := labels(r.last()); got != "consumer/upstream#2:false" {
		t.Errorf("%s", got)
	}
	if _, err := os.Lstat(filepath.Join(mount, "consumer.upstream.1.sha256")); !os.IsNotExist(err) {
		t.Errorf("the dropped link stayed: %v", err)
	}
}

// the config and profile are in a ConfigMap volume and the keys in a Secret volume. the kubelet updates them
// separately. if the config lands first it names a file the Secret doesn't hold yet, which is one reload_error
// until the Secret follows. if the Secret lands first nothing is logged. either way the whole edit is applied once
// both have landed, and the last good set serves in between
func TestKubeletVolumesUpdatedApart(t *testing.T) {
	for _, configFirst := range []bool{true, false} {
		root := t.TempDir()
		cm, sec := filepath.Join(root, "config"), filepath.Join(root, "secret")
		os.Mkdir(cm, 0o755)
		os.Mkdir(sec, 0o755)
		at := func(name string) string {
			if isConfigMapFile(name) {
				return cm
			}
			return sec
		}
		pcm := &projection{t: t, mount: cm, mode: 0o644}
		psec := &projection{t: t, mount: sec, mode: 0o400}
		v1 := render(t, spec("", 1, upstreamKey, false, false), at)
		pcm.write(pick(v1, isConfigMapFile))
		psec.write(pick(v1, func(n string) bool { return !isConfigMapFile(n) }))
		r := kubeRig(t, filepath.Join(cm, "config.json"), config.ReadFile)
		v2 := render(t, spec("", 1, upstreamKey, true, true), at)
		first, second := func() { pcm.write(pick(v2, isConfigMapFile)) }, func() { psec.write(pick(v2, func(n string) bool { return !isConfigMapFile(n) })) }
		if !configFirst {
			first, second = second, first
		}
		first()
		r.poll(5)
		if configFirst {
			r.expect(0, 1)
			if e := r.lines()[0]; e["event"] != "reload_error" || !strings.Contains(e["error"].(string), "digest_file: unreadable") {
				t.Errorf("%v", e)
			}
		} else {
			r.expect(0, 0)
		}
		second()
		r.poll(3)
		lines := 1
		if configFirst {
			lines = 2
		}
		r.expect(1, lines)
		if got := labels(r.last()); got != "consumer/upstream#1:true,consumer/upstream#2:false" {
			t.Errorf("config first %v: %s", configFirst, got)
		}
	}
}

// a swap between two reads of one load mixes the old config with new key files. the mix is never applied. the next
// poll reads the whole new set, and that is applied
func TestKubeletSwapDuringLoad(t *testing.T) {
	mount := t.TempDir()
	at := func(string) string { return mount }
	p := &projection{t: t, mount: mount, mode: 0o400}
	const thirdKey = "ThrowawayThirdUpstreamKey0123456"
	p.write(render(t, spec("", 1, upstreamKey, false, false), at))
	v2 := render(t, spec("", 1, nextKey, true, false), at)
	v3 := render(t, spec("", 1, thirdKey, true, true), at)
	path := filepath.Join(mount, "config.json")
	var reads atomic.Int32
	armed := false
	read := func(name string) ([]byte, error) {
		data, err := config.ReadFile(name)
		// a poll's second read of the config is the load's, so project v3 right after it
		if armed && name == path && reads.Add(1) == 2 {
			armed = false
			p.write(v3)
		}
		return data, err
	}
	r := kubeRig(t, path, read)
	p.write(v2)
	armed = true
	r.poll(1)
	if armed {
		t.Fatal("the swap never ran inside the load")
	}
	r.poll(3)
	r.expect(1, 1)
	for _, inst := range r.applied {
		if got := labels(inst); got != "consumer/upstream#1:true,consumer/upstream#2:false" || inst.Upstreams[0].Key != thirdKey {
			t.Errorf("applied a set no projection held: %s %q", got, inst.Upstreams[0].Key)
		}
	}
}

// requests race a watcher on a short interval while the volume flips between two states. every answer is 200 or 401
// from one whole state and no reload is refused. run with -race
func TestKubeletReloadUnderTraffic(t *testing.T) {
	up := gatewaytest.NewUpstream(t)
	mount := t.TempDir()
	at := func(string) string { return mount }
	// each sender holds one connection and one in-flight slot at a time, and both are free before it sees its
	// answer end. so caps equal to the number of senders refuse none of them
	const senders = 12
	state := func(key string, retired int) gatewaytest.MultiSpec {
		s := spec("", up.Port(), key, true, false)
		s.Upstreams[0].Grants[0].Keys[retired].Retired = true
		s.Upstreams[0].Fields = map[string]any{"in_flight": senders}
		s.MaxConnections = senders
		return s
	}
	// a retires key #1 and sends upstreamKey, b retires key #2 and sends nextKey. both project the same names
	a, b := render(t, state(upstreamKey, 0), at), render(t, state(nextKey, 1), at)
	p := &projection{t: t, mount: mount, mode: 0o400}
	p.write(a)
	path := filepath.Join(mount, "config.json")
	inst, snap, err := reload.Load(path, config.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	s := gatewaytest.Start(t, inst, gateway.Options{ClientTimeout: 5 * time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		reload.New(path, config.ReadFile, snap, s.G.Reload, s.G.Log).Run(ctx, 3*time.Millisecond)
	}()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := 0; i < senders; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			key := []string{keyOne, keyTwo}[i%2]
			for {
				select {
				case <-stop:
					return
				default:
				}
				st := gatewaytest.Send(t, s.Port("upstream"), gatewaytest.Request("/Sessions", "GET", "HTTP/1.1",
					[][2]string{{"Host", "gateway.test"}, {"Authorization", `Example Token="` + key + `"`}}, nil)).Status
				if st != 200 && st != 401 {
					bad.Add(1)
				}
			}
		}(i)
	}
	for i := 0; i < 24; i++ {
		p.write([]map[string][]byte{b, a}[i%2])
		time.Sleep(12 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	cancel()
	<-watched
	if bad.Load() != 0 {
		t.Errorf("%d answers other than 200 or 401", bad.Load())
	}
	allowed, oks := map[any]int{}, 0
	for _, l := range s.Logs() {
		switch {
		case l["event"] == "reload_error":
			t.Errorf("%v", l)
		case l["event"] == "reload_ok":
			oks++
		case l["decision"] == "allow":
			allowed[l["key"]]++
		}
	}
	sent := map[string]int{}
	for _, req := range up.Requests() {
		switch {
		case bytes.Contains(req, []byte(upstreamKey)) && !bytes.Contains(req, []byte(nextKey)):
			sent["a"]++
		case bytes.Contains(req, []byte(nextKey)) && !bytes.Contains(req, []byte(upstreamKey)):
			sent["b"]++
		default:
			sent["mixed"]++
		}
	}
	// only key #2 passes in a and only key #1 in b. each state sends its upstream key
	if oks == 0 || allowed["consumer/upstream#2"] != sent["a"] || allowed["consumer/upstream#1"] != sent["b"] || sent["mixed"] != 0 ||
		sent["a"] == 0 || sent["b"] == 0 {
		t.Errorf("%d reloads, allowed %v, sent %v", oks, allowed, sent)
	}
}
