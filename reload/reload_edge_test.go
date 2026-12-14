package reload_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
	"github.com/jamesearl/sigillite/reload"
)

// a file gone for one poll and back the same is no change. back with new content it is one change, applied once
func TestFileRemovedAndReadded(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, spec(dir, 1, upstreamKey, false, false))
	key := filepath.Join(dir, "upstream.key")
	before := r.read("upstream.key")
	os.Remove(key)
	r.poll(1)
	r.write("upstream.key", before)
	r.poll(3)
	r.expect(0, 0)
	os.Remove(key)
	r.poll(1)
	r.write("upstream.key", []byte(nextKey+"\n"))
	r.poll(2)
	r.expect(1, 1)
	if r.last().Upstreams[0].Key != nextKey {
		t.Errorf("%q", r.last().Upstreams[0].Key)
	}
	// a removed file is one reload_error however long it stays away, and the last good set keeps serving
	os.Remove(key)
	r.poll(8)
	r.expect(1, 2)
	if e := r.lines()[1]; e["event"] != "reload_error" || !strings.Contains(e["error"].(string), "key_file: unreadable") {
		t.Errorf("%v", e)
	}
	r.write("upstream.key", []byte(nextKey+"\n"))
	r.poll(3)
	r.expect(1, 2)
	os.Remove(r.path)
	r.poll(2)
	r.expect(1, 3)
	if e := r.lines()[2]; !strings.Contains(e["error"].(string), "config file unreadable") {
		t.Errorf("%v", e)
	}
}

// a mode that makes a file or its directory unreadable is one reload_error. changing it back logs nothing, since
// the file contents never changed
func TestPermissionFlips(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads files whatever their mode")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "keys")
	os.Mkdir(dir, 0o700)
	r := newRig(t, spec(dir, 1, upstreamKey, false, false))
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	digest := filepath.Join(dir, "consumer.upstream.1.sha256")
	for _, c := range []struct {
		path      string
		off, on   os.FileMode
		errorText string
	}{
		{digest, 0o000, 0o600, "digest_file: unreadable"},
		{dir, 0o000, 0o700, "config file unreadable"},
	} {
		before := len(r.lines())
		if err := os.Chmod(c.path, c.off); err != nil {
			t.Fatal(err)
		}
		r.poll(5)
		lines := r.lines()
		if len(lines) != before+1 || lines[before]["event"] != "reload_error" || !strings.Contains(lines[before]["error"].(string), c.errorText) {
			t.Errorf("%s %v: %v", filepath.Base(c.path), c.off, lines[before:])
		}
		os.Chmod(c.path, c.on)
		r.poll(3)
		if len(r.lines()) != before+1 {
			t.Errorf("after the mode came back: %v", r.lines()[before:])
		}
	}
	r.expect(0, 2)
}

// opening a fifo can block until a writer shows up. the watcher doesn't wait for one, so later edits still apply,
// including a revocation
func TestFifo(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, spec(dir, 1, upstreamKey, false, false))
	name := filepath.Join(dir, "consumer.upstream.1.sha256")
	data := r.read("consumer.upstream.1.sha256")
	os.Remove(name)
	if err := syscall.Mkfifo(name, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if w, err := os.OpenFile(name, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.poll(3)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the watcher is blocked on the fifo")
	}
	r.expect(0, 1)
	if e := r.lines()[0]; e["event"] != "reload_error" || !strings.Contains(e["error"].(string), "digest_file: unreadable") {
		t.Errorf("%v", e)
	}
	os.Remove(name)
	r.write("consumer.upstream.1.sha256", data)
	gatewaytest.WriteMulti(t, spec(dir, 1, upstreamKey, true, true))
	r.poll(2)
	r.expect(1, 2)
}

// while every poll finds new writes, nothing is applied or reported. when they stop, the last set is applied once
func TestBurstOfChanges(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, spec(dir, 1, upstreamKey, false, false))
	keyAt := func(i int) string { return fmt.Sprintf("ThrowawayBurstUpstreamKey%07d", i) }
	for i := 0; i < 20; i++ {
		r.write("upstream.key", []byte(keyAt(i)+"\n"))
		if i%3 == 0 {
			gatewaytest.WriteMulti(t, spec(dir, 1, keyAt(i), i%2 == 0, true))
		}
		r.poll(1)
	}
	r.expect(0, 0)
	r.poll(2)
	r.expect(1, 1)
	if got := r.last().Upstreams[0].Key; got != keyAt(19) {
		t.Errorf("%q", got)
	}
}

// an edit that retires a key and breaks the config is refused whole. the key keeps working and the refusal is one
// log line however many polls pass. the retirement applies once the edit is fixed
func TestInvalidEditWithRevocation(t *testing.T) {
	up := gatewaytest.NewUpstream(t)
	dir := t.TempDir()
	path := gatewaytest.WriteMulti(t, spec(dir, up.Port(), upstreamKey, true, false))
	inst, snap, err := reload.Load(path, config.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	s := gatewaytest.Start(t, inst, gateway.Options{ClientTimeout: 5 * time.Second})
	w := reload.New(path, config.ReadFile, snap, s.G.Reload, s.G.Log)
	get := func(key string) (int, any) {
		st := gatewaytest.Send(t, s.Port("upstream"), gatewaytest.Request("/Sessions", "GET", "HTTP/1.1",
			[][2]string{{"Host", "gateway.test"}, {"Authorization", `Example Token="` + key + `"`}}, nil)).Status
		return st, s.LastLog()["reason"]
	}
	for _, broken := range []func(){
		func() {
			gatewaytest.WriteMulti(t, spec(dir, up.Port(), upstreamKey, true, true))
			cfg, _ := os.ReadFile(path)
			os.WriteFile(path, bytes.Replace(cfg, []byte(`"listen_host"`), []byte(`"listen_hots"`), 1), 0o600)
		},
		func() {
			gatewaytest.WriteMulti(t, spec(dir, up.Port(), upstreamKey, true, true))
			os.WriteFile(filepath.Join(dir, "consumer.upstream.2.sha256"), []byte("not a digest\n"), 0o600)
		},
	} {
		broken()
		for i := 0; i < 10; i++ {
			w.Poll()
		}
		if st, reason := get(keyOne); st != 200 || reason != nil {
			t.Errorf("the key the refused edit retires: %d %v", st, reason)
		}
		gatewaytest.WriteMulti(t, spec(dir, up.Port(), upstreamKey, true, false))
		w.Poll()
	}
	errs := 0
	for _, l := range s.Logs() {
		if l["event"] == "reload_error" {
			errs++
		}
		if l["event"] == "reload_ok" {
			t.Errorf("%v", l)
		}
	}
	if errs != 2 {
		t.Errorf("%d reload errors", errs)
	}
	gatewaytest.WriteMulti(t, spec(dir, up.Port(), upstreamKey, true, true))
	w.Poll()
	w.Poll()
	if st, reason := get(keyOne); st != 401 || reason != "retired" {
		t.Errorf("after the fixed edit: %d %v", st, reason)
	}
	if st, _ := get(keyTwo); st != 200 {
		t.Errorf("key #2: %d", st)
	}
}
