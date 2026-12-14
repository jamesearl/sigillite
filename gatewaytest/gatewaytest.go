// Package gatewaytest runs a gateway on loopback for tests: a raw-socket fake upstream that records the exact
// bytes it receives, raw HTTP client helpers, and an instance built from a profile and test keys.
package gatewaytest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/gateway"
)

// Step bounds every wait in the helpers.
const Step = 5 * time.Second

// Digest is the stored form of a consumer key.
func Digest(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// FakeKey is a 64-hex consumer key derived from a label.
func FakeKey(label string) string {
	return Digest(label)
}

// Upstream is a loopback stand-in that records each request, its head and the body its Content-Length declares,
// and answers with its reply.
type Upstream struct {
	ln       net.Listener
	mu       sync.Mutex
	received [][]byte
	reply    []byte
	handler  func(net.Conn)
	respond  func(head []byte) []byte
	delay    time.Duration
	gate     chan struct{}
	wg       sync.WaitGroup
}

// NewUpstream starts a fake upstream answering 200 with "[]".
func NewUpstream(t testing.TB) *Upstream {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &Upstream{ln: ln, reply: HTTPReply(200, []byte("[]"))}
	go u.accept()
	t.Cleanup(u.Close)
	return u
}

// Port is the fake's port.
func (u *Upstream) Port() int { return u.ln.Addr().(*net.TCPAddr).Port }

func (u *Upstream) accept() {
	for {
		c, err := u.ln.Accept()
		if err != nil {
			return
		}
		u.wg.Add(1)
		go u.serve(c)
	}
}

func (u *Upstream) serve(c net.Conn) {
	defer u.wg.Done()
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(Step))
	var data []byte
	buf := make([]byte, 65536)
	for !bytes.Contains(data, []byte("\r\n\r\n")) {
		n, err := c.Read(buf)
		data = append(data, buf[:n]...)
		if err != nil {
			break
		}
	}
	if end := bytes.Index(data, []byte("\r\n\r\n")); end >= 0 {
		for want := end + 4 + contentLength(data[:end]); len(data) < want; {
			n, err := c.Read(buf)
			data = append(data, buf[:n]...)
			if err != nil {
				break
			}
		}
	}
	c.SetReadDeadline(time.Time{})
	u.mu.Lock()
	u.received = append(u.received, data)
	gate, delay, handler, reply, respond := u.gate, u.delay, u.handler, u.reply, u.respond
	u.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-time.After(2 * Step):
		}
	}
	time.Sleep(delay)
	switch {
	case handler != nil:
		handler(c)
		return
	case respond != nil:
		reply = respond(data)
	}
	c.Write(reply)
	if framed(reply) {
		resetAfterPeer(c)
	}
}

// contentLength is a request head's first Content-Length, 0 when it has none or its value fails to parse.
func contentLength(head []byte) int {
	for _, line := range strings.Split(string(head), "\r\n")[1:] {
		if name, value, _ := strings.Cut(line, ":"); strings.EqualFold(name, "Content-Length") {
			n, _ := strconv.Atoi(strings.TrimSpace(value))
			return n
		}
	}
	return 0
}

// framed reports whether a reply's Content-Length is exactly its body, so its reader knows the end and closes
// first.
func framed(reply []byte) bool {
	head, body, ok := bytes.Cut(reply, []byte("\r\n\r\n"))
	if !ok {
		return false
	}
	n := -1
	for _, line := range strings.Split(string(head), "\r\n")[1:] {
		name, value, _ := strings.Cut(line, ":")
		switch strings.ToLower(name) {
		case "content-length":
			if n >= 0 {
				return false
			}
			v, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				return false
			}
			n = v
		case "transfer-encoding":
			return false
		}
	}
	return n == len(body)
}

// resetAfterPeer waits a short while for the peer to close and then resets, so neither end keeps the connection
// in TIME_WAIT (each one also holds a host conntrack entry for two minutes); a peer still open closes as usual.
func resetAfterPeer(c net.Conn) {
	c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	buf := make([]byte, 512)
	for {
		_, err := c.Read(buf)
		if err == io.EOF {
			c.(*net.TCPConn).SetLinger(0)
			return
		}
		if err != nil {
			return
		}
	}
}

// SetReply sets the bytes every later request gets.
func (u *Upstream) SetReply(b []byte) {
	u.mu.Lock()
	u.reply, u.handler, u.respond = b, nil, nil
	u.mu.Unlock()
}

// SetResponder answers every later request with what f returns for its head; f may sleep.
func (u *Upstream) SetResponder(f func(head []byte) []byte) {
	u.mu.Lock()
	u.respond, u.handler = f, nil
	u.mu.Unlock()
}

// SetHandler answers every later request with f.
func (u *Upstream) SetHandler(f func(net.Conn)) {
	u.mu.Lock()
	u.handler = f
	u.mu.Unlock()
}

// SetDelay delays every later reply.
func (u *Upstream) SetDelay(d time.Duration) {
	u.mu.Lock()
	u.delay = d
	u.mu.Unlock()
}

// Hold makes later requests wait until Release.
func (u *Upstream) Hold() {
	u.mu.Lock()
	u.gate = make(chan struct{})
	u.mu.Unlock()
}

// Release lets held requests answer.
func (u *Upstream) Release() {
	u.mu.Lock()
	if u.gate != nil {
		close(u.gate)
		u.gate = nil
	}
	u.mu.Unlock()
}

// Requests are the requests received so far, each head with its body.
func (u *Upstream) Requests() [][]byte {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([][]byte(nil), u.received...)
}

// Clear drops the requests received so far.
func (u *Upstream) Clear() {
	u.mu.Lock()
	u.received = nil
	u.mu.Unlock()
}

// WaitFor waits until n requests have arrived.
func (u *Upstream) WaitFor(n int) bool {
	deadline := time.Now().Add(Step)
	for time.Now().Before(deadline) {
		if len(u.Requests()) >= n {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// Close stops the fake.
func (u *Upstream) Close() {
	u.Release()
	u.ln.Close()
	u.wg.Wait()
}

// HTTPReply is an HTTP/1.1 reply with headers and a Content-Length.
func HTTPReply(status int, body []byte, headers ...[2]string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.1 %d OK\r\n", status)
	if len(headers) == 0 {
		headers = [][2]string{{"Content-Type", "application/json"}}
	}
	for _, h := range headers {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n", len(body))
	b.Write(body)
	return b.Bytes()
}

// ChunkedReply is a chunked 200 reply.
func ChunkedReply(body []byte, chunk int) []byte {
	var b bytes.Buffer
	b.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n")
	for i := 0; i < len(body); i += chunk {
		part := body[i:min(i+chunk, len(body))]
		fmt.Fprintf(&b, "%x\r\n", len(part))
		b.Write(part)
		b.WriteString("\r\n")
	}
	b.WriteString("0\r\n\r\n")
	return b.Bytes()
}

// Request is a raw request: the request line, each header as given, a blank line and the body.
func Request(target, method, version string, headers [][2]string, body []byte) []byte {
	var b bytes.Buffer
	b.WriteString(method + " " + target + " " + version + "\r\n")
	for _, h := range headers {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	b.WriteString("\r\n")
	b.Write(body)
	return b.Bytes()
}

// Response is a parsed reply; Status 0 means none came.
type Response struct {
	Status  int
	Headers [][2]string
	Body    []byte
	Raw     []byte
}

// Header is the first value of name.
func (r Response) Header(name string) (string, bool) {
	for _, h := range r.Headers {
		if h[0] == name {
			return h[1], true
		}
	}
	return "", false
}

// Names are the header names in order.
func (r Response) Names() []string {
	var out []string
	for _, h := range r.Headers {
		out = append(out, h[0])
	}
	return out
}

// ParseResponse splits raw reply bytes.
func ParseResponse(data []byte) Response {
	head, body, found := bytes.Cut(data, []byte("\r\n\r\n"))
	if !found {
		return Response{Body: data, Raw: data}
	}
	lines := strings.Split(string(head), "\r\n")
	parts := strings.SplitN(lines[0], " ", 3)
	status := 0
	if len(parts) >= 2 {
		status, _ = strconv.Atoi(parts[1])
	}
	r := Response{Status: status, Body: body, Raw: data}
	for _, l := range lines[1:] {
		k, v, _ := strings.Cut(l, ": ")
		r.Headers = append(r.Headers, [2]string{k, v})
	}
	return r
}

// Connect opens a connection with Step as its timeout.
func Connect(t testing.TB, port int) *net.TCPConn {
	c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(port), Step)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.(*net.TCPConn)
}

// ReadToEOF reads until EOF or a reset.
func ReadToEOF(c net.Conn) []byte {
	c.SetReadDeadline(time.Now().Add(Step))
	var out []byte
	buf := make([]byte, 65536)
	for {
		n, err := c.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			return out
		}
	}
}

// Send writes data, reads to EOF and parses the reply. A send cut short by the peer still reads what came.
func Send(t testing.TB, port int, data []byte) Response {
	c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(port), Step)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetWriteDeadline(time.Now().Add(Step))
	c.Write(data)
	r := ParseResponse(ReadToEOF(c))
	// the peer has closed: a reset leaves it no TIME_WAIT
	c.(*net.TCPConn).SetLinger(0)
	return r
}

// SendHalfClose is Send with the write side shut after the data.
func SendHalfClose(t testing.TB, port int, data []byte) Response {
	c := Connect(t, port)
	c.Write(data)
	c.CloseWrite()
	r := ParseResponse(ReadToEOF(c))
	c.SetLinger(0)
	return r
}

// WaitClosed is how long until the peer closes c, or false if it stays open for timeout; data is discarded.
func WaitClosed(c net.Conn, timeout time.Duration) (time.Duration, bool) {
	started := time.Now()
	buf := make([]byte, 65536)
	for time.Since(started) < timeout {
		c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, err := c.Read(buf)
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			continue
		}
		if err != nil {
			return time.Since(started), true
		}
	}
	return 0, false
}

// DripUntilClosed sends b every interval until the peer closes c; how long that took, or false after timeout.
func DripUntilClosed(c net.Conn, interval, timeout time.Duration, b []byte) (time.Duration, bool) {
	started := time.Now()
	buf := make([]byte, 65536)
	for time.Since(started) < timeout {
		c.SetWriteDeadline(time.Now().Add(Step))
		if _, err := c.Write(b); err != nil {
			return time.Since(started), true
		}
		c.SetReadDeadline(time.Now().Add(interval))
		_, err := c.Read(buf)
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			continue
		}
		if err != nil {
			return time.Since(started), true
		}
	}
	return 0, false
}

// NonReader connects with a small receive buffer, sends request and reads nothing.
func NonReader(t testing.TB, port int, request []byte, rcvbuf int) *net.TCPConn {
	d := net.Dialer{Timeout: Step, Control: func(_, _ string, rc syscall.RawConn) error {
		return rc.Control(func(fd uintptr) {
			syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, rcvbuf)
		})
	}}
	nc, err := d.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	c := nc.(*net.TCPConn)
	t.Cleanup(func() { c.Close() })
	c.Write(request)
	return c
}

// ResetClose closes c with a reset.
func ResetClose(c *net.TCPConn) {
	c.SetLinger(0)
	c.Close()
}

// Ending is "eof" or "reset" once c ends after its buffered bytes, with the bytes read, or "" if it stays open
// for timeout.
func Ending(c net.Conn, timeout time.Duration) (string, int) {
	got, started := 0, time.Now()
	buf := make([]byte, 65536)
	for time.Since(started) < timeout {
		c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, err := c.Read(buf)
		got += n
		var ne net.Error
		switch {
		case err == nil:
		case errors.As(err, &ne) && ne.Timeout():
		case errors.Is(err, syscall.ECONNRESET):
			return "reset", got
		default:
			return "eof", got
		}
	}
	return "", got
}

// SendQueues are the send-queue bytes of every IPv4 socket on local port, closed ones the kernel still holds
// included, from /proc/net/tcp.
func SendQueues(port int) []int {
	f, err := os.Open("/proc/net/tcp")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []int
	s := bufio.NewScanner(f)
	s.Scan()
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 5 {
			continue
		}
		local := fields[1]
		p, _ := strconv.ParseInt(local[strings.LastIndex(local, ":")+1:], 16, 32)
		if int(p) != port {
			continue
		}
		q, _ := strconv.ParseInt(strings.SplitN(fields[4], ":", 2)[0], 16, 64)
		out = append(out, int(q))
	}
	return out
}

// Grant is a consumer's grant with its plaintext key, or with Keys for a rotation.
type Grant struct {
	Consumer string
	Key      string
	// Keys, when set, are written as the grant's keys list and Key is ignored.
	Keys []Key
	// Username is written for the basic form.
	Username string
	Routes   []string
}

// Key is one entry of a grant's keys list.
type Key struct {
	N       int
	Key     string
	Retired bool
}

// Spec describes an instance with one upstream.
type Spec struct {
	Profile      []byte
	UpstreamKey  string
	UpstreamPort int
	// PreviousKey, when set, is written as previous_key_file.
	PreviousKey string
	Grants      []Grant
	// Expires defaults to 2031-01-01T00:00:00Z.
	Expires string
	// Edit changes the instance document before it is loaded.
	Edit func(cfg map[string]any)
	// Dir is where the files go, a fresh temp dir when empty.
	Dir string
}

// Build writes the profile, the key and digest files and the instance config into a temp dir and loads it.
// The upstream id is "upstream" and its target is 127.0.0.1 at UpstreamPort.
func Build(t testing.TB, s Spec) *config.Instance {
	t.Helper()
	inst, err := BuildErr(t, s)
	if err != nil {
		t.Fatal(err)
	}
	return inst
}

// BuildErr is Build returning the load error.
func BuildErr(t testing.TB, s Spec) (*config.Instance, error) {
	return config.Load(Write(t, s), config.ReadFile)
}

// Write writes the files of Build and returns the config's path.
func Write(t testing.TB, s Spec) string {
	dir := s.Dir
	if dir == "" {
		dir = t.TempDir()
	}
	if s.Expires == "" {
		s.Expires = "2031-01-01T00:00:00Z"
	}
	write := writer(t, dir)
	u := upstreamDoc(write, UpstreamSpec{ID: "upstream", Profile: "profile", Key: s.UpstreamKey, PreviousKey: s.PreviousKey,
		Port: s.UpstreamPort, Grants: s.Grants}, 1, func(consumer, _ string, n int) string {
		if n == 1 {
			return "consumer-" + consumer + ".sha256"
		}
		return fmt.Sprintf("consumer-%s.%d.sha256", consumer, n)
	})
	cfg := map[string]any{
		"listen_host": "127.0.0.1",
		"expires":     s.Expires,
		"profiles":    map[string]any{"profile": write("profile.json", s.Profile)},
		"upstreams":   []any{u},
	}
	if s.Edit != nil {
		s.Edit(cfg)
	}
	return write("config.json", marshal(t, cfg))
}

func writer(t testing.TB, dir string) func(name string, data []byte) string {
	return func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
}

func marshal(t testing.TB, v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// UpstreamSpec is one upstream of a MultiSpec.
type UpstreamSpec struct {
	ID string
	// Profile names an entry of MultiSpec.Profiles.
	Profile string
	// Key is the upstream key, none written when empty.
	Key         string
	PreviousKey string
	// Port is the fake upstream's port.
	Port   int
	Grants []Grant
	// Fields are more upstream fields, in_flight or timeout_s for example.
	Fields map[string]any
}

// MultiSpec describes an instance of several upstreams.
type MultiSpec struct {
	Profiles  map[string][]byte
	Upstreams []UpstreamSpec
	// Expires defaults to 2031-01-01T00:00:00Z.
	Expires        string
	MaxConnections int
	// Dir is where the files go, a fresh temp dir when empty. File names are fixed, so writing a changed spec
	// into the same Dir rewrites the files in place.
	Dir string
}

// upstreamDoc writes an upstream's files; digestName names a grant key's digest file. No grants is an empty list.
func upstreamDoc(write func(string, []byte) string, u UpstreamSpec, listenPort int, digestName func(consumer, id string, n int) string) map[string]any {
	grants := []any{}
	for _, g := range u.Grants {
		routes := make([]any, len(g.Routes))
		for i, r := range g.Routes {
			routes[i] = r
		}
		doc := map[string]any{"consumer": g.Consumer, "routes": routes}
		if g.Keys == nil {
			doc["digest_file"] = write(digestName(g.Consumer, u.ID, 1), []byte(Digest(g.Key)+"\n"))
		} else {
			var keys []any
			for _, k := range g.Keys {
				entry := map[string]any{"n": k.N, "digest_file": write(digestName(g.Consumer, u.ID, k.N), []byte(Digest(k.Key)+"\n"))}
				if k.Retired {
					entry["retired"] = true
				}
				keys = append(keys, entry)
			}
			doc["keys"] = keys
		}
		if g.Username != "" {
			doc["username"] = g.Username
		}
		grants = append(grants, doc)
	}
	doc := map[string]any{"id": u.ID, "profile": u.Profile, "listen_port": listenPort,
		"target": map[string]any{"host": "127.0.0.1", "port": u.Port}, "grants": grants}
	if u.Key != "" {
		doc["key_file"] = write(u.ID+".key", []byte(u.Key+"\n"))
	}
	if u.PreviousKey != "" {
		doc["previous_key_file"] = write(u.ID+".previous.key", []byte(u.PreviousKey+"\n"))
	}
	for k, v := range u.Fields {
		doc[k] = v
	}
	return doc
}

// WriteMulti writes the files of a MultiSpec and returns the config's path. Upstream i listens on port
// 10000+i in the config; Start binds its own loopback ports.
func WriteMulti(t testing.TB, s MultiSpec) string {
	dir := s.Dir
	if dir == "" {
		dir = t.TempDir()
	}
	if s.Expires == "" {
		s.Expires = "2031-01-01T00:00:00Z"
	}
	write := writer(t, dir)
	profiles := map[string]any{}
	for name, data := range s.Profiles {
		profiles[name] = write(name+".profile.json", data)
	}
	var ups []any
	for i, u := range s.Upstreams {
		ups = append(ups, upstreamDoc(write, u, 10000+i, func(consumer, id string, n int) string {
			return fmt.Sprintf("%s.%s.%d.sha256", consumer, id, n)
		}))
	}
	cfg := map[string]any{"listen_host": "127.0.0.1", "expires": s.Expires, "profiles": profiles, "upstreams": ups}
	if s.MaxConnections != 0 {
		cfg["max_connections"] = s.MaxConnections
	}
	return write("config.json", marshal(t, cfg))
}

// BuildMulti writes and loads a MultiSpec.
func BuildMulti(t testing.TB, s MultiSpec) *config.Instance {
	t.Helper()
	inst, err := config.Load(WriteMulti(t, s), config.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	return inst
}

// Buffer is a log sink safe for concurrent writers.
type Buffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *Buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// String is everything written.
func (b *Buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Lines are the written lines, decoded.
func (b *Buffer) Lines(t testing.TB) []map[string]any {
	var out []map[string]any
	for _, l := range strings.Split(b.String(), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line %q: %v", l, err)
		}
		out = append(out, m)
	}
	return out
}

// Server is a gateway on loopback listeners.
type Server struct {
	t         testing.TB
	G         *gateway.Gateway
	Out       *Buffer
	listeners map[string]*net.TCPListener
}

// Clock is the time Start runs a gateway at when opts sets no Clock: 2030-06-01, before every fixture's expiry.
func Clock() time.Time { return time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC) }

// Start serves inst on 127.0.0.1 with a fresh port per upstream. opts.Out is replaced with the server's buffer, and
// a nil opts.Clock defaults to Clock. Each prepare runs on the gateway before it serves.
func Start(t testing.TB, inst *config.Instance, opts gateway.Options, prepare ...func(*gateway.Gateway)) *Server {
	t.Helper()
	if opts.Clock == nil {
		opts.Clock = Clock
	}
	s := &Server{t: t, Out: &Buffer{}, listeners: map[string]*net.TCPListener{}}
	opts.Out = s.Out
	s.G = gateway.New(inst, opts)
	for _, f := range prepare {
		f(s.G)
	}
	lns := map[string]net.Listener{}
	for _, u := range inst.Upstreams {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		lns[u.ID] = ln
		s.listeners[u.ID] = ln.(*net.TCPListener)
	}
	s.G.Serve(lns)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		s.G.Shutdown(ctx)
	})
	return s
}

// Port is the listener port of upstream id.
func (s *Server) Port(id string) int { return s.listeners[id].Addr().(*net.TCPAddr).Port }

// Listener is the listener of upstream id.
func (s *Server) Listener(id string) *net.TCPListener { return s.listeners[id] }

// Logs are the log lines so far.
func (s *Server) Logs() []map[string]any { return s.Out.Lines(s.t) }

// LastLog is the latest log line.
func (s *Server) LastLog() map[string]any {
	logs := s.Logs()
	if len(logs) == 0 {
		s.t.Fatal("no log line")
	}
	return logs[len(logs)-1]
}

// WaitLogs waits until there are n log lines, or timeout passes.
func (s *Server) WaitLogs(n int, timeout time.Duration) []map[string]any {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if logs := s.Logs(); len(logs) >= n {
			return logs
		}
		time.Sleep(10 * time.Millisecond)
	}
	return s.Logs()
}

// SetSendBuffer fixes the send buffer of upstream id's listener, which accepted sockets inherit.
func (s *Server) SetSendBuffer(id string, size int) {
	raw, _ := s.listeners[id].SyscallConn()
	raw.Control(func(fd uintptr) {
		syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, size)
	})
}
