package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
	"github.com/jamesearl/sigillite/httphead"
	"github.com/jamesearl/sigillite/logline"
	"github.com/jamesearl/sigillite/reload"
)

// a child process started with SIGILLITE_TEST_MAIN runs main's logic with those arguments, as a deployed process would
func TestMain(m *testing.M) {
	if args := os.Getenv("SIGILLITE_TEST_MAIN"); args != "" {
		if os.Getenv("SIGILLITE_TEST_NO_FILE_BYTES") != "" {
			// a write to a regular file fails with EFBIG: the go runtime ignores the SIGXFSZ that comes with it
			var lim syscall.Rlimit
			syscall.Getrlimit(syscall.RLIMIT_FSIZE, &lim)
			lim.Cur = 0
			if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
				os.Exit(3)
			}
		}
		os.Exit(run(strings.Split(args, "\n"), os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

const profileJSON = `{"name": "example-1", "path_case": "insensitive", "key_pattern": "[A-Za-z0-9]{16,128}",
  "inbound": {"form": "scheme_params", "header": "Authorization", "scheme": "Example", "param": "Token"},
  "refuse": {"headers": ["X-Example-Token"], "query": ["AccessKey"]},
  "outbound": {"form": "header", "header": "Authorization", "template": "Example Token=\"{key}\""},
  "deny": ["GET /Auth/**"],
  "routes": {"sessions": {"method": "GET", "path": "/Sessions"}}}`

const upstreamKey = "ThrowawayUpstreamKey0123456789ab"

var consumerKey = gatewaytest.FakeKey("sigillite throwaway consumer key")

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func nextYear() string { return time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339) }

func spec(upstreamPort, listenPort int) gatewaytest.Spec {
	return gatewaytest.Spec{Profile: []byte(profileJSON), UpstreamKey: upstreamKey, UpstreamPort: upstreamPort,
		Grants: []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: []string{"sessions"}}},
		Edit: func(cfg map[string]any) {
			cfg["upstreams"].([]any)[0].(map[string]any)["listen_port"] = listenPort
		}}
}

func runIn(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestCheckBadConfig(t *testing.T) {
	s := spec(1, 8096)
	s.UpstreamKey = "Throwaway UpstreamKey0123456789"
	path := gatewaytest.Write(t, s)
	for _, cmd := range []string{"check", "serve"} {
		code, out, errs := runIn(cmd, "--config", path)
		lines := strings.Split(strings.TrimSpace(errs), "\n")
		var rec map[string]any
		if code != 2 || out != "" || len(lines) != 1 || json.Unmarshal([]byte(lines[0]), &rec) != nil || rec["event"] != "config_error" ||
			strings.Contains(errs, "UpstreamKey") {
			t.Errorf("%s: %d %q %q", cmd, code, out, errs)
		}
	}
	code, _, errs := runIn("check", "--config", t.TempDir()+"/absent.json")
	if code != 2 || !strings.Contains(errs, "config_error") {
		t.Errorf("%d %q", code, errs)
	}
}

func TestUsageErrors(t *testing.T) {
	path := gatewaytest.Write(t, spec(1, 8096))
	for _, args := range [][]string{{}, {"check"}, {"check", "--config"}, {"check", "--config", path, "extra"},
		{"check", "--conf", path}, {"Check", "--config", path}, {"serve", "--config", path, "--running", path},
		{"check", "--config", path, "--running", ""}, {"check", "--running", path}} {
		if code, out, errs := runIn(args...); code != 2 || out != "" || !strings.Contains(errs, "usage") {
			t.Errorf("%q: %d %q %q", args, code, out, errs)
		}
	}
}

type proc struct {
	t      *testing.T
	cmd    *exec.Cmd
	mu     sync.Mutex
	lines  []map[string]any
	raw    []string
	stderr bytes.Buffer
	done   chan struct{}
	port   int
	up     *gatewaytest.Upstream
}

func startProc(t *testing.T) *proc {
	return startProcIn(t, "", nil)
}

func startProcIn(t *testing.T, dir string, edit func(s *gatewaytest.Spec)) *proc {
	p := &proc{t: t, up: gatewaytest.NewUpstream(t), done: make(chan struct{})}
	p.port = freePort(t)
	s := spec(p.up.Port(), p.port)
	s.Dir, s.Expires = dir, nextYear()
	if edit != nil {
		edit(&s)
	}
	path := gatewaytest.Write(t, s)
	p.cmd = exec.Command(os.Args[0], "-test.run=^$")
	p.cmd.Env = append(os.Environ(), "SIGILLITE_TEST_MAIN=serve\n--config\n"+path)
	p.cmd.Stderr = &p.stderr
	stdout, err := p.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer close(p.done)
		s := bufio.NewScanner(stdout)
		for s.Scan() {
			var m map[string]any
			if err := json.Unmarshal(s.Bytes(), &m); err != nil {
				t.Errorf("stdout line %q", s.Text())
				continue
			}
			p.mu.Lock()
			p.lines = append(p.lines, m)
			p.raw = append(p.raw, s.Text())
			p.mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		if p.cmd.ProcessState == nil {
			p.cmd.Process.Kill()
			p.cmd.Wait()
		}
	})
	if !p.waitFor(func(ls []map[string]any) bool { return len(ls) > 0 && ls[0]["event"] == "start" }, gatewaytest.Step) {
		t.Fatalf("no start line; stderr %q", p.stderr.String())
	}
	return p
}

func (p *proc) logs() []map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]map[string]any(nil), p.lines...)
}

func (p *proc) waitFor(cond func([]map[string]any) bool, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond(p.logs()) {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond(p.logs())
}

func (p *proc) records(key string, value any) []map[string]any {
	var out []map[string]any
	for _, l := range p.logs() {
		if l[key] == value {
			out = append(out, l)
		}
	}
	return out
}

func (p *proc) stop() int {
	p.cmd.Process.Signal(syscall.SIGTERM)
	p.cmd.Wait()
	<-p.done
	return p.cmd.ProcessState.ExitCode()
}

func get(key string) []byte {
	hs := [][2]string{{"Host", "gateway.test"}}
	if key != "" {
		hs = append(hs, [2]string{"Authorization", `Example Token="` + key + `"`})
	}
	return gatewaytest.Request("/Sessions", "GET", "HTTP/1.1", hs, nil)
}

func TestServeSIGTERM(t *testing.T) {
	p := startProc(t)
	start := p.logs()[0]
	if start["upstream"] != "upstream" || fmt.Sprint(start["consumers"]) != "[consumer]" || fmt.Sprint(start["expired"]) != "[]" ||
		start["deny_rules"] != 1.0 || start["profile"] != "example-1" {
		t.Errorf("%v", start)
	}
	if r := gatewaytest.Send(t, p.port, get(consumerKey)); r.Status != 200 {
		t.Errorf("%+v", r)
	}
	if code := p.stop(); code != 0 {
		t.Errorf("exit %d", code)
	}
	logs := p.logs()
	if len(logs) != 3 || jsonInt(logs[1]["status"]) != 200 || logs[2]["event"] != "stop" || p.stderr.Len() != 0 {
		t.Errorf("%v %q", logs, p.stderr.String())
	}
	for _, raw := range p.raw {
		if strings.Contains(raw, upstreamKey) || strings.Contains(raw, consumerKey) {
			t.Errorf("secret in %q", raw)
		}
	}
}

func TestServeSIGTERMInFlight(t *testing.T) {
	p := startProc(t)
	p.up.SetDelay(time.Second)
	result := make(chan int, 1)
	go func() { result <- gatewaytest.Send(t, p.port, get(consumerKey)).Status }()
	if !p.up.WaitFor(1) {
		t.Fatal("no upstream request")
	}
	started := time.Now()
	p.cmd.Process.Signal(syscall.SIGTERM)
	time.Sleep(100 * time.Millisecond)
	if c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", p.port), time.Second); err == nil {
		c.Close()
		t.Error("still accepting after SIGTERM")
	}
	if s := <-result; s != 200 {
		t.Errorf("in-flight request got %d", s)
	}
	p.cmd.Wait()
	<-p.done
	if code := p.cmd.ProcessState.ExitCode(); code != 0 || time.Since(started) > 3*time.Second {
		t.Errorf("exit %d after %v", code, time.Since(started))
	}
}

func TestServeShutdownSilentConnection(t *testing.T) {
	p := startProc(t)
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", p.port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(100 * time.Millisecond)
	started := time.Now()
	if code := p.stop(); code != 0 {
		t.Errorf("exit %d", code)
	}
	if el := time.Since(started); el > gateway.ClientTimeout+2*time.Second {
		t.Errorf("took %v", el)
	}
	if logs := p.logs(); logs[len(logs)-1]["event"] != "stop" || jsonInt(logs[len(logs)-1]["open"]) != 0 {
		t.Errorf("%v", logs)
	}
}

func TestServeListenFailure(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	path := gatewaytest.Write(t, spec(1, ln.Addr().(*net.TCPAddr).Port))
	code, out, errs := runIn("serve", "--config", path)
	if code != 1 || out != "" || !strings.Contains(errs, "listen_error") {
		t.Errorf("%d %q %q", code, out, errs)
	}
}

func jsonInt(v any) int {
	if f, ok := v.(float64); ok {
		return int(f)
	}
	return -1
}

func TestProductionValues(t *testing.T) {
	if gateway.ClientTimeout != 5*time.Second || gateway.FirstByte != time.Second || gateway.MaxUpstreamBody != 1<<20 ||
		gateway.LogBurst != 20 || gateway.AcceptGiveUp != 30*time.Second ||
		reload.Interval != 2*time.Second ||
		httphead.MaxHeadBytes != 8192 || httphead.MaxPathBytes != 512 || httphead.MaxQueryBytes != 512 ||
		httphead.MaxSegments != 16 || httphead.MaxLines != 100 || logline.Redacted != "<redacted>" {
		t.Error("a production limit changed")
	}
	inst, err := config.Load(gatewaytest.Write(t, spec(1, 8096)), config.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	u := inst.Upstreams[0]
	if inst.MaxConnections != 16 || u.MaxConnections != 16 || u.InFlight != 8 || u.Timeout != 5*time.Second {
		t.Errorf("defaults %d %d %d %v", inst.MaxConnections, u.MaxConnections, u.InFlight, u.Timeout)
	}
	g := gateway.New(inst, gateway.Options{})
	if g.Grace() != 16*time.Second {
		t.Errorf("grace %v", g.Grace())
	}
}

func near(t *testing.T, what string, got, want time.Duration) {
	t.Helper()
	if got < want-100*time.Millisecond || got > want+1500*time.Millisecond {
		t.Errorf("%s: %v, want about %v", what, got, want)
	}
}

// the limits main serves with, measured on a child process with nothing overridden
func TestProductionHeadDeadline(t *testing.T) {
	p := startProc(t)
	var socks []net.Conn
	opened := map[net.Conn]time.Time{}
	for i := 0; i < 16; i++ {
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", p.port), gatewaytest.Step)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		opened[c] = time.Now()
		socks = append(socks, c)
	}
	socks[0].Write([]byte("GET /Sessions HTTP/1.1\r\nX-Drip: "))
	if r := gatewaytest.Send(t, p.port, get(consumerKey)); r.Status != 0 {
		t.Errorf("%d", r.Status)
	}
	if !p.waitFor(func([]map[string]any) bool { return len(p.records("event", "connection_refused")) > 0 }, gatewaytest.Step) {
		t.Fatal("no refusal")
	}
	closed := map[net.Conn]time.Duration{}
	buf := make([]byte, 65536)
	for len(closed) < len(socks) && time.Since(opened[socks[len(socks)-1]]) < 3*gateway.ClientTimeout {
		for _, c := range socks {
			if _, done := closed[c]; done {
				continue
			}
			if c == socks[0] {
				c.SetWriteDeadline(time.Now().Add(time.Second))
				if _, err := c.Write([]byte("a")); err != nil {
					closed[c] = time.Since(opened[c])
					continue
				}
			}
			c.SetReadDeadline(time.Now().Add(5 * time.Millisecond))
			if _, err := c.Read(buf); err != nil && !isTimeout(err) {
				closed[c] = time.Since(opened[c])
			}
		}
	}
	if len(closed) != 16 {
		t.Fatalf("%d closed", len(closed))
	}
	// the dripping head keeps the head deadline; the silent connections are cut at the first-byte deadline
	for c, el := range closed {
		if c == socks[0] {
			near(t, "head cut", el, gateway.ClientTimeout)
		} else {
			near(t, "silent cut", el, gateway.FirstByte)
		}
	}
	if !p.waitFor(func([]map[string]any) bool {
		return len(p.records("reason", "client_timeout")) == 1 && len(p.records("reason", "first_byte_timeout")) == 15
	}, gatewaytest.Step) {
		t.Errorf("%d timeouts, %d first-byte cuts", len(p.records("reason", "client_timeout")), len(p.records("reason", "first_byte_timeout")))
	}
	if r := gatewaytest.Send(t, p.port, get(consumerKey)); r.Status != 200 {
		t.Errorf("%d", r.Status)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

func TestProductionReplyDeadline(t *testing.T) {
	p := startProc(t)
	p.up.SetReply(gatewaytest.HTTPReply(200, bytes.Repeat([]byte("x"), gateway.MaxUpstreamBody)))
	c := gatewaytest.NonReader(t, p.port, get(consumerKey), 4096)
	if !p.waitFor(func([]map[string]any) bool { return len(p.records("reason", "client_write_timeout")) > 0 },
		gateway.ClientTimeout+gatewaytest.Step) {
		t.Fatal("no cut")
	}
	rec := p.records("reason", "client_write_timeout")[0]
	if jsonInt(rec["status"]) != 200 || rec["decision"] != "allow" || jsonInt(rec["bytes"]) >= gateway.MaxUpstreamBody {
		t.Errorf("%v", rec)
	}
	near(t, "cut", time.Duration(rec["ms"].(float64))*time.Millisecond, gateway.ClientTimeout)
	if how, _ := gatewaytest.Ending(c, gatewaytest.Step); how != "reset" {
		t.Errorf("%s", how)
	}
	for _, q := range gatewaytest.SendQueues(p.port) {
		if q != 0 {
			t.Errorf("queued %d", q)
		}
	}
}

func TestProductionInFlightCapAndUpstreamTimeout(t *testing.T) {
	p := startProc(t)
	p.up.Hold()
	type result struct {
		status  int
		elapsed time.Duration
	}
	results := make(chan result, 8)
	for i := 0; i < 8; i++ {
		go func() {
			c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", p.port), gatewaytest.Step)
			if err != nil {
				results <- result{}
				return
			}
			defer c.Close()
			t0 := time.Now()
			c.Write(get(consumerKey))
			c.SetReadDeadline(time.Now().Add(3 * gatewaytest.Step))
			var data []byte
			buf := make([]byte, 4096)
			for {
				n, err := c.Read(buf)
				data = append(data, buf[:n]...)
				if err != nil {
					break
				}
			}
			results <- result{gatewaytest.ParseResponse(data).Status, time.Since(t0)}
		}()
	}
	if !p.up.WaitFor(8) {
		t.Fatal("upstream never saw 8")
	}
	if r := gatewaytest.Send(t, p.port, get(consumerKey)); r.Status != 503 {
		t.Errorf("%d", r.Status)
	}
	for i := 0; i < 8; i++ {
		r := <-results
		if r.status != 504 {
			t.Errorf("%d", r.status)
		}
		near(t, "upstream timeout", r.elapsed, 5*time.Second)
	}
	if !p.waitFor(func([]map[string]any) bool { return len(p.records("reason", "upstream_timeout")) == 8 }, gatewaytest.Step) {
		t.Errorf("%d timeouts", len(p.records("reason", "upstream_timeout")))
	}
	if n := len(p.records("reason", "busy")); n != 1 {
		t.Errorf("%d busy", n)
	}
}

func rotatingGrants(retire bool) []gatewaytest.Grant {
	return []gatewaytest.Grant{{Consumer: "consumer", Routes: []string{"sessions"},
		Keys: []gatewaytest.Key{{N: 1, Key: consumerKey, Retired: retire}, {N: 2, Key: otherKey}}}}
}

func rotatingSpec(dir string, upstreamPort, listenPort int, retire bool) gatewaytest.Spec {
	s := spec(upstreamPort, listenPort)
	s.Dir = dir
	s.Grants = rotatingGrants(retire)
	return s
}

var otherKey = gatewaytest.FakeKey("sigillite throwaway other key")

func TestCheckCountsAndLabels(t *testing.T) {
	path := gatewaytest.Write(t, rotatingSpec(t.TempDir(), 1, 8096, true))
	code, out, errs := runIn("check", "--config", path)
	var rec map[string]any
	if code != 0 || errs != "" || json.Unmarshal([]byte(out), &rec) != nil {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	for k, v := range map[string]string{"event": "config_ok", "upstreams": "[upstream]", "grants": "1", "keys": "2",
		"labels": "[consumer/upstream#1 consumer/upstream#2]", "retired": "[consumer/upstream#1]", "previous_upstream_keys": "[]",
		"expires": "2031-01-01T00:00:00Z"} {
		if fmt.Sprint(rec[k]) != v {
			t.Errorf("%s: %v", k, rec[k])
		}
	}
	if strings.Contains(out, consumerKey) || strings.Contains(out, gatewaytest.Digest(consumerKey)) {
		t.Error("a key in the check line")
	}
}

func TestCheckMatchesReloadError(t *testing.T) {
	dir := t.TempDir()
	path := gatewaytest.Write(t, rotatingSpec(dir, 1, 8096, false))
	_, snap, err := reload.Load(path, config.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, data string }{{"upstream.key", "Throwaway UpstreamKey0123456789"},
		{"consumer-consumer.2.sha256", strings.ToUpper(gatewaytest.Digest(otherKey))}, {"profile.json", `{"name": "x"}`}} {
		before, _ := os.ReadFile(filepath.Join(dir, c.name))
		os.WriteFile(filepath.Join(dir, c.name), []byte(c.data), 0o600)
		var buf bytes.Buffer
		w := reload.New(path, config.ReadFile, snap, func(*config.Instance) []string { return nil },
			logline.NewLogger(&buf, logline.NewScrubber(nil)).Write)
		w.Poll()
		w.Poll()
		var reloadErr, checkErr map[string]any
		json.Unmarshal(buf.Bytes(), &reloadErr)
		code, _, errs := runIn("check", "--config", path)
		json.Unmarshal([]byte(errs), &checkErr)
		if code != 2 || reloadErr["event"] != "reload_error" || checkErr["event"] != "config_error" || reloadErr["error"] == nil ||
			reloadErr["error"] != checkErr["error"] {
			t.Errorf("%s: %d %v %v", c.name, code, reloadErr, checkErr)
		}
		os.WriteFile(filepath.Join(dir, c.name), before, 0o600)
	}
}

func TestServeReload(t *testing.T) {
	dir := t.TempDir()
	p := startProcIn(t, dir, func(s *gatewaytest.Spec) { s.Grants = rotatingGrants(false) })
	if start := p.logs()[0]; fmt.Sprint(start["keys"]) != "[consumer/upstream#1 consumer/upstream#2]" || fmt.Sprint(start["retired"]) != "[]" {
		t.Errorf("%v", start)
	}
	send := func(key string, status int, label string) {
		t.Helper()
		before := len(p.logs())
		if r := gatewaytest.Send(t, p.port, get(key)); r.Status != status {
			t.Errorf("%d, want %d", r.Status, status)
		}
		if !p.waitFor(func(ls []map[string]any) bool { return len(ls) > before }, gatewaytest.Step) || p.logs()[before]["key"] != label {
			t.Errorf("%v", p.logs()[before:])
		}
	}
	send(consumerKey, 200, "consumer/upstream#1")
	retired := rotatingSpec(dir, p.up.Port(), p.port, true)
	retired.Expires = nextYear()
	gatewaytest.Write(t, retired)
	if !p.waitFor(func([]map[string]any) bool { return len(p.records("event", "reload_ok")) == 1 }, 3*reload.Interval+gatewaytest.Step) {
		t.Fatalf("no reload: %v", p.logs())
	}
	if ok := p.records("event", "reload_ok")[0]; fmt.Sprint(ok["retired"]) != "[consumer/upstream#1]" {
		t.Errorf("%v", ok)
	}
	send(consumerKey, 401, "consumer/upstream#1")
	if last := p.logs()[len(p.logs())-1]; last["reason"] != "retired" {
		t.Errorf("%v", last)
	}
	send(otherKey, 200, "consumer/upstream#2")
	os.WriteFile(filepath.Join(dir, "profile.json"), []byte(`{"name": "x"}`), 0o600)
	if !p.waitFor(func([]map[string]any) bool { return len(p.records("event", "reload_error")) == 1 }, 3*reload.Interval+gatewaytest.Step) {
		t.Fatalf("no reload error: %v", p.logs())
	}
	send(otherKey, 200, "consumer/upstream#2")
	if code := p.stop(); code != 0 || p.stderr.Len() != 0 {
		t.Errorf("exit %d %q", code, p.stderr.String())
	}
	for _, raw := range p.raw {
		if strings.Contains(raw, upstreamKey) || strings.Contains(raw, consumerKey) || strings.Contains(raw, otherKey) {
			t.Errorf("secret in %q", raw)
		}
	}
}

func TestAwait(t *testing.T) {
	failed := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := await(ctx, failed); code != 0 {
		t.Errorf("signal: %d", code)
	}
	failed <- errors.New("upstream alpha: accept failed")
	if code := await(context.Background(), failed); code != 1 {
		t.Errorf("failed listener: %d", code)
	}
	done := make(chan int)
	go func() { done <- await(context.Background(), make(chan error)) }()
	select {
	case code := <-done:
		t.Errorf("returned %d with nothing to end it", code)
	case <-time.After(100 * time.Millisecond):
	}
}
