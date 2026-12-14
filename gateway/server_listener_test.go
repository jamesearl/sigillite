package gateway_test

import (
	"context"
	"errors"
	"net"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
)

type pair struct {
	t    *testing.T
	s    *gatewaytest.Server
	ups  map[string]*gatewaytest.Upstream
	keys map[string]string
}

func pairSpec(ups map[string]*gatewaytest.Upstream, total int, caps map[string]int) gatewaytest.MultiSpec {
	fields := func(id string) map[string]any {
		f := map[string]any{"timeout_s": 5}
		if n, ok := caps[id]; ok {
			f["max_connections"] = n
		}
		return f
	}
	grant := func(key string) []gatewaytest.Grant {
		return []gatewaytest.Grant{{Consumer: "consumer", Key: key, Routes: []string{"sessions"}}}
	}
	return gatewaytest.MultiSpec{Profiles: map[string][]byte{"p": []byte(profileJSON)}, MaxConnections: total,
		Upstreams: []gatewaytest.UpstreamSpec{
			{ID: "alpha", Profile: "p", Key: upstreamKey, Port: ups["alpha"].Port(), Grants: grant(consumerKey), Fields: fields("alpha")},
			{ID: "beta", Profile: "p", Key: nextUpstreamKey, Port: ups["beta"].Port(), Grants: grant(otherKey), Fields: fields("beta")}}}
}

func startPair(t *testing.T, total int, caps map[string]int, opts gateway.Options) *pair {
	t.Helper()
	p := &pair{t: t, ups: map[string]*gatewaytest.Upstream{"alpha": gatewaytest.NewUpstream(t), "beta": gatewaytest.NewUpstream(t)},
		keys: map[string]string{"alpha": consumerKey, "beta": otherKey}}
	if opts.ClientTimeout == 0 {
		opts.ClientTimeout = 5 * time.Second
	}
	p.s = gatewaytest.Start(t, gatewaytest.BuildMulti(t, pairSpec(p.ups, total, caps)), opts)
	return p
}

func (p *pair) get(id string) gatewaytest.Response {
	return gatewaytest.Send(p.t, p.s.Port(id), request("/Sessions", nil, p.keys[id], "GET", "HTTP/1.1", nil))
}

// lines are the log lines of upstream id whose field has value; a reason or decision is a request line's
func (p *pair) lines(id, field string, value any) []map[string]any {
	return linesOf(p.s.Logs(), id, field, value)
}

func linesOf(lines []map[string]any, id, field string, value any) []map[string]any {
	var out []map[string]any
	for _, l := range lines {
		if l["upstream"] == id && l[field] == value && (field == "event" || l["event"] == nil) {
			out = append(out, l)
		}
	}
	return out
}

// hold opens n connections to id that each send one byte, so they wait for the head deadline
func (p *pair) hold(id string, n int) []*net.TCPConn {
	var out []*net.TCPConn
	for i := 0; i < n; i++ {
		c := connect(p.t, p.s.Port(id))
		c.Write([]byte("G"))
		out = append(out, c)
	}
	return out
}

func dialPort(port int) (*net.TCPConn, error) {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}

// a client without a key keeps alpha's listener full, reconnecting just inside the first-byte deadline: beta's
// consumer is served throughout, and alpha's quiet closes and refusals are in the log
func TestListenerKeylessFlood(t *testing.T) {
	p := startPair(t, 16, nil, gateway.Options{})
	if r := p.get("beta"); r.Status != 200 {
		t.Fatalf("baseline %d", r.Status)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var dials atomic.Int64
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, err := dialPort(p.s.Port("alpha"))
				if err != nil {
					continue
				}
				dials.Add(1)
				select {
				case <-stop:
				case <-time.After(900 * time.Millisecond):
				}
				gatewaytest.ResetClose(c)
			}
		}()
	}
	time.Sleep(300 * time.Millisecond)
	served, refused := 0, 0
	end := time.Now().Add(3 * time.Second)
	for time.Now().Before(end) {
		if r := p.get("beta"); r.Status == 200 {
			served++
		} else {
			refused++
		}
		time.Sleep(100 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	if refused != 0 || served < 10 {
		t.Errorf("beta's consumer served %d, refused %d, while alpha took %d dials", served, refused, dials.Load())
	}
	if n := len(p.lines("beta", "event", "connection_refused")); n != 0 {
		t.Errorf("%d refusals on beta", n)
	}
	waitFor(func() bool { return len(p.lines("alpha", "reason", "quiet_close")) >= 16 })
	if q, r := len(p.lines("alpha", "reason", "quiet_close")), len(p.lines("alpha", "event", "connection_refused")); q < 16 || r < 8 {
		t.Errorf("alpha's flood left %d quiet closes and %d refusals in the log", q, r)
	}
}

func TestCapTotalUnderFlood(t *testing.T) {
	p := startPair(t, 6, map[string]int{"alpha": 2}, gateway.Options{})
	var peak atomic.Int64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if n := int64(p.s.G.OpenConnections()); n > peak.Load() {
				peak.Store(n)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	var wg sync.WaitGroup
	for _, id := range []string{"alpha", "beta", "alpha", "beta"} {
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if c, err := dialPort(p.s.Port(id)); err == nil {
					c.Write([]byte("G"))
					time.Sleep(300 * time.Millisecond)
					gatewaytest.ResetClose(c)
				}
			}()
		}
	}
	wg.Wait()
	close(stop)
	<-sampled
	if peak.Load() != 6 {
		t.Errorf("peak %d open, total 6", peak.Load())
	}
	if !waitFor(func() bool { return p.s.G.OpenConnections() == 0 }) {
		t.Errorf("%d open", p.s.G.OpenConnections())
	}
}

// faulty fails its next fails Accepts with err, every one while fails is negative, then accepts normally
type faulty struct {
	net.Listener
	mu    sync.Mutex
	fails int
	err   error
	calls int
}

func (f *faulty) accepts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *faulty) Accept() (net.Conn, error) {
	f.mu.Lock()
	f.calls++
	failing := f.fails != 0
	if f.fails > 0 {
		f.fails--
	}
	f.mu.Unlock()
	if failing {
		return nil, f.err
	}
	return f.Listener.Accept()
}

func (f *faulty) fail(n int) {
	f.mu.Lock()
	f.fails = n
	f.mu.Unlock()
}

func acceptError(ln net.Listener, errno syscall.Errno) error {
	return &net.OpError{Op: "accept", Net: "tcp", Addr: ln.Addr(), Err: os.NewSyscallError("accept4", errno)}
}

type waits struct {
	mu  sync.Mutex
	got []time.Duration
}

func (w *waits) after(d time.Duration) <-chan time.Time {
	w.mu.Lock()
	w.got = append(w.got, d)
	w.mu.Unlock()
	c := make(chan time.Time, 1)
	c <- time.Now()
	return c
}

func (w *waits) list() []time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]time.Duration(nil), w.got...)
}

// served is a gateway on two loopback listeners, alpha's wrapped by f, outside gatewaytest so a test can wrap
// and close listeners and shut the gateway down itself
type served struct {
	g      *gateway.Gateway
	out    *gatewaytest.Buffer
	ports  map[string]int
	raw    map[string]net.Listener
	failed <-chan error
	f      *faulty
	p      *pair
}

func serveFaulty(t *testing.T, fails int, wait func(time.Duration) <-chan time.Time) *served {
	t.Helper()
	return serveFaultyWith(t, fails, syscall.ENOBUFS, wait)
}

func serveFaultyWith(t *testing.T, fails int, errno syscall.Errno, wait func(time.Duration) <-chan time.Time) *served {
	t.Helper()
	ups := map[string]*gatewaytest.Upstream{"alpha": gatewaytest.NewUpstream(t), "beta": gatewaytest.NewUpstream(t)}
	inst := gatewaytest.BuildMulti(t, pairSpec(ups, 16, nil))
	s := &served{out: &gatewaytest.Buffer{}, ports: map[string]int{}, raw: map[string]net.Listener{}}
	s.g = gateway.New(inst, gateway.Options{Out: s.out, Clock: gatewaytest.Clock, ClientTimeout: 5 * time.Second})
	if wait != nil {
		s.g.SetAcceptWait(wait)
	}
	for _, id := range []string{"alpha", "beta"} {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s.raw[id] = ln
		s.ports[id] = ln.Addr().(*net.TCPAddr).Port
	}
	s.f = &faulty{Listener: s.raw["alpha"], fails: fails}
	s.f.err = acceptError(s.raw["alpha"], errno)
	s.failed = s.g.Serve(map[string]net.Listener{"alpha": s.f, "beta": s.raw["beta"]})
	s.p = &pair{t: t, ups: ups, keys: map[string]string{"alpha": consumerKey, "beta": otherKey}}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		s.g.Shutdown(ctx)
		for _, ln := range s.raw {
			ln.Close()
		}
	})
	return s
}

func (s *served) get(t *testing.T, id string) gatewaytest.Response {
	return gatewaytest.Send(t, s.ports[id], request("/Sessions", nil, s.p.keys[id], "GET", "HTTP/1.1", nil))
}

func (s *served) events(name string) []map[string]any {
	var out []map[string]any
	for _, l := range s.out.Lines(s.p.t) {
		if l["event"] == name {
			out = append(out, l)
		}
	}
	return out
}

// one accept error that is no timeout, ENOBUFS as accept returns it when socket buffers run out, is retried
// after a short wait and logged; the listener then serves as before
func TestAcceptErrorRetry(t *testing.T) {
	s := serveFaulty(t, 1, nil)
	if r := s.get(t, "beta"); r.Status != 200 {
		t.Fatalf("beta %d", r.Status)
	}
	if r := s.get(t, "alpha"); r.Status != 200 {
		t.Fatalf("alpha after one ENOBUFS: %d; log %s", r.Status, s.out.String())
	}
	errs := s.events("accept_error")
	if len(errs) != 1 {
		t.Fatalf("%v", errs)
	}
	e := errs[0]
	if e["upstream"] != "alpha" || !strings.Contains(e["error"].(string), "no buffer space") || jsonNumber(e["retry_ms"]) != 5 ||
		len(e) != 5 || e["ts"] == nil {
		t.Errorf("%v", e)
	}
	select {
	case err := <-s.failed:
		t.Errorf("a recovered listener reported %v", err)
	default:
	}
}

// accept errors in a row wait 5 ms, doubling to 1 s; once the waits since the last accepted connection reach
// AcceptGiveUp the listener stops, says so once, and reports its error; the other listener keeps serving
func TestAcceptGiveUp(t *testing.T) {
	var want []time.Duration
	total := time.Duration(0)
	for d := 5 * time.Millisecond; total < gateway.AcceptGiveUp; d = min(2*d, time.Second) {
		want = append(want, d)
		total += d
	}
	// the give-up ends net/http's Serve whatever the error: EMFILE and ENFILE, which a process or the host out of
	// descriptors gets and net.Error calls temporary, stop the listener as ENOBUFS does. Serve then never retries
	// on its own: no accept beyond the budget, no Accept error line of its own, one listener_failed and one report
	for _, errno := range []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS} {
		t.Run(errno.Error(), func(t *testing.T) {
			var ne net.Error
			probe := &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", errno)}
			if temporary := errors.As(error(probe), &ne) && ne.Temporary(); temporary != (errno != syscall.ENOBUFS) {
				t.Fatalf("temporary %v", temporary)
			}
			w := &waits{}
			s := serveFaultyWith(t, -1, errno, w.after)
			var err error
			select {
			case err = <-s.failed:
			case <-time.After(gatewaytest.Step):
				t.Fatalf("no failure after %v: %d accepts, %d accept_error lines, %d server_error lines", gatewaytest.Step,
					s.f.accepts(), len(s.events("accept_error")), len(s.events("server_error")))
			}
			if !errors.Is(err, errno) || !strings.Contains(err.Error(), "alpha") || !strings.Contains(err.Error(), errno.Error()) {
				t.Errorf("%v", err)
			}
			time.Sleep(50 * time.Millisecond)
			if got := w.list(); !slices.Equal(got, want) {
				t.Errorf("waits %v, want %v", got, want)
			}
			if n := len(s.events("accept_error")); n != len(want) {
				t.Errorf("%d accept_error lines for %d waits", n, len(want))
			}
			if n := s.f.accepts(); n != len(want)+1 {
				t.Errorf("%d accepts for %d waits", n, len(want))
			}
			if n := len(s.events("server_error")); n != 0 {
				t.Errorf("net/http retried itself: %v", s.events("server_error"))
			}
			failed := s.events("listener_failed")
			if len(failed) != 1 || failed[0]["upstream"] != "alpha" || !strings.Contains(failed[0]["error"].(string), errno.Error()) ||
				len(failed[0]) != 4 {
				t.Errorf("%v", failed)
			}
			if r := s.get(t, "beta"); r.Status != 200 {
				t.Errorf("beta after alpha stopped: %d", r.Status)
			}
			if c, err := dialPort(s.ports["alpha"]); err == nil {
				c.Close()
				t.Error("alpha's port still takes connections")
			}
			select {
			case err := <-s.failed:
				t.Errorf("a second report %v", err)
			default:
			}
		})
	}
}

func TestAcceptBackoffReset(t *testing.T) {
	w := &waits{}
	s := serveFaulty(t, 3, w.after)
	if r := s.get(t, "alpha"); r.Status != 200 {
		t.Fatalf("%d", r.Status)
	}
	s.f.fail(2)
	if r := s.get(t, "alpha"); r.Status != 200 {
		t.Fatalf("%d", r.Status)
	}
	got := w.list()
	want := []time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond, 5 * time.Millisecond, 10 * time.Millisecond}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%v, want %v", got, want)
			break
		}
	}
}

func TestAcceptClosedListener(t *testing.T) {
	s := serveFaulty(t, 0, nil)
	if r := s.get(t, "alpha"); r.Status != 200 {
		t.Fatalf("%d", r.Status)
	}
	s.raw["alpha"].Close()
	select {
	case err := <-s.failed:
		if !errors.Is(err, net.ErrClosed) || !strings.Contains(err.Error(), "alpha") {
			t.Errorf("%v", err)
		}
	case <-time.After(gatewaytest.Step):
		t.Fatal("no failure reported")
	}
	if a, f := len(s.events("accept_error")), len(s.events("listener_failed")); a != 0 || f != 1 {
		t.Errorf("%d retries, %d failure lines", a, f)
	}
	if r := s.get(t, "beta"); r.Status != 200 {
		t.Errorf("beta %d", r.Status)
	}
}

func TestShutdown(t *testing.T) {
	s := serveFaulty(t, 0, nil)
	if r := s.get(t, "alpha"); r.Status != 200 {
		t.Fatalf("%d", r.Status)
	}
	ctx, cancel := context.WithTimeout(context.Background(), gatewaytest.Step)
	defer cancel()
	if err := s.g.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case err := <-s.failed:
		t.Errorf("%v", err)
	default:
	}
	if n := len(s.events("listener_failed")) + len(s.events("accept_error")); n != 0 {
		t.Errorf("%s", s.out.String())
	}
}

func TestShutdownDuringAcceptWait(t *testing.T) {
	s := serveFaulty(t, -1, nil)
	if !waitFor(func() bool { return len(s.events("accept_error")) >= 9 }) {
		t.Fatalf("%d retries", len(s.events("accept_error")))
	}
	ctx, cancel := context.WithTimeout(context.Background(), gatewaytest.Step)
	defer cancel()
	started := time.Now()
	if err := s.g.Shutdown(ctx); err != nil {
		t.Errorf("%v", err)
	}
	if el := time.Since(started); el > 300*time.Millisecond {
		t.Errorf("shutdown took %v", el)
	}
	select {
	case err := <-s.failed:
		t.Errorf("%v", err)
	default:
	}
	if n := len(s.events("listener_failed")); n != 0 {
		t.Errorf("%d", n)
	}
}

// suppressed is how many of id's lines of reason the log_suppressed lines counted, and those lines
func suppressed(lines []map[string]any, id, reason string) (int, []map[string]any) {
	n := 0
	var out []map[string]any
	for _, l := range lines {
		if l["event"] == "log_suppressed" && l["upstream"] == id {
			if c, ok := l["reasons"].(map[string]any)[reason]; ok {
				n += jsonNumber(c)
				out = append(out, l)
			}
		}
	}
	return n, out
}

func summaries(t *testing.T, lines []map[string]any) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range lines {
		if l["event"] != "log_suppressed" {
			continue
		}
		out = append(out, l)
		reasons, ok := l["reasons"].(map[string]any)
		sum := 0
		for _, c := range reasons {
			if jsonNumber(c) < 1 {
				t.Errorf("a count under 1: %v", l)
			}
			sum += jsonNumber(c)
		}
		if !ok || len(l) != 5 || l["ts"] == nil || l["upstream"] == nil || sum != jsonNumber(l["suppressed"]) || sum < 1 {
			t.Errorf("%v", l)
		}
	}
	return out
}

func TestLogLimitConnectionRefusals(t *testing.T) {
	for _, c := range []struct {
		event   string
		total   int
		perPeer map[string]int
	}{{"connection_refused", 2, nil}, {"peer_refused", 16, map[string]int{"alpha": 1, "beta": 1}}} {
		t.Run(c.event, func(t *testing.T) {
			p := startPeerPair(t, c.total, c.perPeer)
			p.hold("alpha", 1)
			p.hold("beta", 1)
			waitFor(func() bool { return p.s.G.OpenConnections() == 2 })
			end := time.Now().Add(2 * time.Second)
			dials := 0
			for time.Now().Before(end) {
				c, err := dialPort(p.s.Port("alpha"))
				if err != nil {
					continue
				}
				dials++
				gatewaytest.ResetClose(c)
			}
			if r := p.get("beta"); r.Status != 0 {
				t.Errorf("beta %d", r.Status)
			}
			accounted := func() int {
				n, _ := suppressed(p.s.Logs(), "alpha", c.event)
				return n + len(p.lines("alpha", "event", c.event))
			}
			if !waitFor(func() bool { return accounted() == dials }) {
				t.Errorf("%d dials, %d accounted", dials, accounted())
			}
			written := len(p.lines("alpha", "event", c.event))
			n, sums := suppressed(p.s.Logs(), "alpha", c.event)
			if dials < 4*gateway.LogBurst || written > 4*gateway.LogBurst || written < gateway.LogBurst || n == 0 || len(sums) > 4 {
				t.Errorf("%d dials: %d lines, %d suppressed in %d summaries", dials, written, n, len(sums))
			}
			summaries(t, p.s.Logs())
			if len(p.lines("beta", "event", c.event)) != 1 {
				t.Errorf("beta's refusal: %v", p.lines("beta", "event", c.event))
			}
			if len(p.s.Logs()) > 6*gateway.LogBurst {
				t.Errorf("%d lines in 2 s", len(p.s.Logs()))
			}
		})
	}
}

func (p *pair) burst(id string, n int, raw []byte) (time.Duration, []int) {
	started := time.Now()
	var statuses []int
	for i := 0; i < n; i++ {
		statuses = append(statuses, gatewaytest.Send(p.t, p.s.Port(id), raw).Status)
	}
	return time.Since(started), statuses
}

func allStatus(statuses []int, want int) bool {
	for _, s := range statuses {
		if s != want {
			return false
		}
	}
	return true
}

func TestLogLimitKeylessRefusals(t *testing.T) {
	extra := 7
	for _, c := range []struct {
		reason string
		status int
		raw    []byte
	}{
		{"syntax", 400, request("/Sessions/", nil, consumerKey, "GET", "HTTP/1.1", nil)},
		{"credential_form:AccessKey", 400, request("/Sessions?AccessKey=x", nil, consumerKey, "GET", "HTTP/1.1", nil)},
	} {
		t.Run(c.reason, func(t *testing.T) {
			p := startPair(t, 16, nil, gateway.Options{})
			el, statuses := p.burst("alpha", gateway.LogBurst+extra, c.raw)
			if !allStatus(statuses, c.status) {
				t.Fatalf("%v", statuses)
			}
			_, bs := p.burst("beta", 3, c.raw)
			if !allStatus(bs, c.status) {
				t.Fatalf("%v", bs)
			}
			waitFor(func() bool {
				n, _ := suppressed(p.s.Logs(), "alpha", c.reason)
				return n+len(p.lines("alpha", "reason", c.reason)) == gateway.LogBurst+extra
			})
			written := len(p.lines("alpha", "reason", c.reason))
			n, _ := suppressed(p.s.Logs(), "alpha", c.reason)
			if written+n != gateway.LogBurst+extra || el < time.Second && (written != gateway.LogBurst || n != extra) {
				t.Errorf("%d sent in %v: %d lines, %d suppressed", gateway.LogBurst+extra, el, written, n)
			}
			if b := len(p.lines("beta", "reason", c.reason)); b != 3 {
				t.Errorf("beta: %d lines", b)
			}
			if bn, _ := suppressed(p.s.Logs(), "beta", c.reason); bn != 0 {
				t.Errorf("beta suppressed %d", bn)
			}
		})
	}
}

func TestLogLimitSharedBudget(t *testing.T) {
	p := startPair(t, 16, nil, gateway.Options{})
	started := time.Now()
	p.burst("alpha", gateway.LogBurst+5, request("/Sessions", nil, "", "GET", "HTTP/1.1", nil))
	for i := 0; i < 3; i++ {
		if r := gatewaytest.Send(t, p.s.Port("alpha"), request("/Sessions", nil, wrongKey, "GET", "HTTP/1.1", nil)); r.Status != 401 {
			t.Fatalf("%d", r.Status)
		}
	}
	if r := gatewaytest.Send(t, p.s.Port("alpha"), request("/Sessions", nil, consumerKey, "BREW", "HTTP/1.1", nil)); r.Status != 501 {
		t.Fatalf("%d", r.Status)
	}
	if r := gatewaytest.Send(t, p.s.Port("beta"), request("/Sessions", nil, wrongKey, "GET", "HTTP/1.1", nil)); r.Status != 401 {
		t.Fatalf("%d", r.Status)
	}
	if time.Since(started) >= time.Second {
		t.Skipf("the sends took %v", time.Since(started))
	}
	if b := len(p.lines("beta", "reason", "unknown_token")); b != 1 {
		t.Errorf("beta %d", b)
	}
	if !waitFor(func() bool { return len(summaries(t, p.s.Logs())) == 1 }) {
		t.Fatalf("%v", summaries(t, p.s.Logs()))
	}
	sum := summaries(t, p.s.Logs())[0]
	want := map[string]any{"no_token": 5.0, "unknown_token": 3.0, "method": 1.0}
	if sum["upstream"] != "alpha" || jsonNumber(sum["suppressed"]) != 9 || !reflect.DeepEqual(sum["reasons"], want) {
		t.Errorf("%v", sum)
	}
	if w := len(p.lines("alpha", "reason", "no_token")); w != gateway.LogBurst {
		t.Errorf("%d no_token lines", w)
	}
	if u, m := len(p.lines("alpha", "reason", "unknown_token")), len(p.lines("alpha", "reason", "method")); u != 0 || m != 0 {
		t.Errorf("%d unknown_token and %d method lines past the budget", u, m)
	}
}

// one keyless client cycling through every reason it can cause, from 8 connections at once, gets at most
// LogBurst lines a second written on the listener plus one count line; every connection is accounted for, by a
// line or a count
func TestLogLimitReasonCycle(t *testing.T) {
	h := start(t, setup{})
	hp := "Host: " + hostHeader + "\r\n"
	heads := []string{
		"GET /a HTTP/1.1\r\n\r\n",
		"GET /a b HTTP/1.1\r\n" + hp + "\r\n",
		"GET /a HTTP/1.1\r\n" + hp + "Expect: x\r\n\r\n",
		"BREW /a HTTP/1.1\r\n" + hp + "\r\n",
		"GET /a HTTP/1.1\r\n" + hp + "Content-Length: 1\r\n\r\n",
		"GET /a HTTP/1.1\r\n" + hp + "X-Legacy-Token: 1\r\n\r\n",
		"GET /a?AccessKey=1 HTTP/1.1\r\n" + hp + "\r\n",
		"GET /a HTTP/1.1\r\n" + hp + "\r\n",
		"GET /a HTTP/1.1\r\n" + hp + "Authorization: x\r\n\r\n",
		"GET /a HTTP/1.1\r\n" + hp + "Authorization: x\r\nAuthorization: y\r\n\r\n",
		"GET /a HTTP/1.1\r\n" + hp + "Authorization: " + sdkHeader(wrongKey) + "\r\n\r\n",
		"",
		"GET /a HTT",
	}
	started := time.Now()
	stop := started.Add(2 * time.Second)
	var wg sync.WaitGroup
	var dials atomic.Int64
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; time.Now().Before(stop); i++ {
				c, err := dialPort(h.port)
				if err != nil {
					continue
				}
				dials.Add(1)
				if hd := heads[i%len(heads)]; hd != "" {
					c.Write([]byte(hd))
				}
				if i%len(heads) < len(heads)-2 {
					c.SetReadDeadline(time.Now().Add(time.Second))
					c.Read(make([]byte, 512))
				}
				gatewaytest.ResetClose(c)
			}
		}(w)
	}
	wg.Wait()
	accounted := func() int {
		n := 0
		for _, l := range h.logs() {
			switch {
			case l["event"] == "log_suppressed":
				n += jsonNumber(l["suppressed"])
			case l["event"] == nil || l["event"] == "connection_refused":
				n++
			}
		}
		return n
	}
	if !waitFor(func() bool { return accounted() == int(dials.Load()) }) {
		t.Errorf("%d connections, %d accounted", dials.Load(), accounted())
	}
	windows := int(time.Since(started)/time.Second) + 1
	sums := summaries(t, h.logs())
	if n := len(h.logs()); n > windows*(gateway.LogBurst+1) || dials.Load() < int64(4*gateway.LogBurst) || len(sums) == 0 {
		t.Errorf("%d lines in %d windows for %d connections, %d summaries", n, windows, dials.Load(), len(sums))
	}
	reasons := map[string]bool{}
	for _, s := range sums {
		for r := range s["reasons"].(map[string]any) {
			reasons[r] = true
		}
	}
	if len(reasons) < 8 {
		t.Errorf("the counts name only %v", reasons)
	}
}

func TestLogLimitSkipsAuthenticated(t *testing.T) {
	n := gateway.LogBurst + 10
	p := startPair(t, 16, nil, gateway.Options{})
	_, ok := p.burst("alpha", n, request("/Sessions", nil, consumerKey, "GET", "HTTP/1.1", nil))
	_, denied := p.burst("alpha", n, request("/System/Ping", nil, consumerKey, "GET", "HTTP/1.1", nil))
	if !allStatus(ok, 200) || !allStatus(denied, 403) {
		t.Fatalf("%v %v", ok, denied)
	}
	expired := startPair(t, 16, nil, gateway.Options{Clock: func() time.Time { return expires.Add(time.Hour) }})
	_, exp := expired.burst("alpha", n, request("/Sessions", nil, consumerKey, "GET", "HTTP/1.1", nil))
	if !allStatus(exp, 401) {
		t.Fatalf("%v", exp)
	}
	time.Sleep(1200 * time.Millisecond)
	if a, d := len(p.lines("alpha", "decision", "allow")), len(p.lines("alpha", "reason", "no_rule")); a != n || d != n {
		t.Errorf("%d allowed lines, %d no_rule lines, of %d each", a, d, n)
	}
	if e := len(expired.lines("alpha", "reason", "expired")); e != n {
		t.Errorf("%d expired lines of %d", e, n)
	}
	for _, s := range []*pair{p, expired} {
		for _, l := range s.s.Logs() {
			if l["event"] == "log_suppressed" {
				t.Errorf("%v", l)
			}
		}
	}
}

func TestLogLimitNewSecond(t *testing.T) {
	p := startPair(t, 16, nil, gateway.Options{})
	raw := request("/Sessions", nil, "", "GET", "HTTP/1.1", nil)
	if el, _ := p.burst("alpha", gateway.LogBurst, raw); el >= time.Second {
		t.Skipf("the burst took %v", el)
	}
	time.Sleep(1200 * time.Millisecond)
	if n, s := suppressed(p.s.Logs(), "alpha", "no_token"); n != 0 || len(s) != 0 {
		t.Errorf("%v", s)
	}
	if el, _ := p.burst("alpha", gateway.LogBurst+1, raw); el >= time.Second {
		t.Skipf("the burst took %v", el)
	}
	waitFor(func() bool { n, _ := suppressed(p.s.Logs(), "alpha", "no_token"); return n == 1 })
	if w := len(p.lines("alpha", "reason", "no_token")); w != 2*gateway.LogBurst {
		t.Errorf("%d lines", w)
	}
	if n, s := suppressed(p.s.Logs(), "alpha", "no_token"); n != 1 || len(s) != 1 {
		t.Errorf("%v", s)
	}
}

func TestLogLimitQuietCloses(t *testing.T) {
	p := startPair(t, 64, nil, gateway.Options{})
	sent := gateway.LogBurst + 9
	started := time.Now()
	for i := 0; i < sent; i++ {
		c, err := dialPort(p.s.Port("alpha"))
		if err != nil {
			t.Fatal(err)
		}
		gatewaytest.ResetClose(c)
	}
	el := time.Since(started)
	waitFor(func() bool {
		n, _ := suppressed(p.s.Logs(), "alpha", "quiet_close")
		return n+len(p.lines("alpha", "reason", "quiet_close")) == sent
	})
	written := len(p.lines("alpha", "reason", "quiet_close"))
	n, _ := suppressed(p.s.Logs(), "alpha", "quiet_close")
	if written+n != sent || el < 500*time.Millisecond && written != gateway.LogBurst {
		t.Errorf("%d closes in %v: %d lines, %d suppressed", sent, el, written, n)
	}
}

func TestLogLimitShutdown(t *testing.T) {
	s := serveFaulty(t, 0, nil)
	raw := request("/Sessions", nil, "", "GET", "HTTP/1.1", nil)
	for i := 0; i < gateway.LogBurst+4; i++ {
		gatewaytest.Send(t, s.ports["alpha"], raw)
	}
	ctx, cancel := context.WithTimeout(context.Background(), gatewaytest.Step)
	defer cancel()
	s.g.Shutdown(ctx)
	lines := s.out.Lines(t)
	if len(lines) < 2 || lines[len(lines)-1]["event"] != "stop" {
		t.Fatalf("%v", lines)
	}
	n, sum := suppressed(lines, "alpha", "no_token")
	if w := len(linesOf(lines, "alpha", "reason", "no_token")); n+w != gateway.LogBurst+4 || len(sum) != 1 {
		t.Errorf("%d written, %d suppressed in %v", w, n, sum)
	}
	time.Sleep(1200 * time.Millisecond)
	if again, _ := suppressed(s.out.Lines(t), "alpha", "no_token"); again != n {
		t.Errorf("counted again after the stop: %d then %d", n, again)
	}
}

func TestStartLineCaps(t *testing.T) {
	p := startPair(t, 7, map[string]int{"beta": 2}, gateway.Options{})
	ls := map[string]net.Listener{"alpha": p.s.Listener("alpha"), "beta": p.s.Listener("beta")}
	p.s.G.LogStart(ls)
	got := map[any]int{}
	for _, l := range p.s.Logs() {
		if l["event"] == "start" {
			got[l["upstream"]] = jsonNumber(l["max_connections"])
		}
	}
	if len(got) != 2 || got["alpha"] != 5 || got["beta"] != 2 {
		t.Errorf("%v", got)
	}
}
