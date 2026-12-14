package gateway

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/jamesearl/sigillite/httphead"
	"github.com/jamesearl/sigillite/logline"
)

// connCap counts one listener's connections, in all and by client address. perPeer is the part of max one
// address may hold, 0 for none of its own; the counts by address are kept either way, so a reload that sets it
// sees the connections already open.
type connCap struct {
	mu      sync.Mutex
	open    int
	max     int
	perPeer int
	peers   map[netip.Addr]int
	// refused and peerRefused count the connections refused at max and at perPeer
	refused, peerRefused int
}

func newConnCap(max, perPeer int) *connCap {
	return &connCap{max: max, perPeer: perPeer, peers: map[netip.Addr]int{}}
}

// acquire takes a slot for a connection from addr, or names why it is refused, the listener full
// (connection_refused) or addr at its share (peer_refused), with that refusal's count.
func (c *connCap) acquire(addr netip.Addr) (string, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open >= c.max {
		c.refused++
		return "connection_refused", c.refused
	}
	if c.perPeer > 0 && c.peers[addr] >= c.perPeer {
		c.peerRefused++
		return "peer_refused", c.peerRefused
	}
	c.open++
	c.peers[addr]++
	return "", 0
}

func (c *connCap) release(addr netip.Addr) {
	c.mu.Lock()
	c.open--
	if c.peers[addr]--; c.peers[addr] == 0 {
		delete(c.peers, addr)
	}
	c.mu.Unlock()
}

func (c *connCap) setMax(n, perPeer int) {
	c.mu.Lock()
	c.max, c.perPeer = n, perPeer
	c.mu.Unlock()
}

func (c *connCap) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.open
}

// slotCap counts one upstream's requests in flight.
type slotCap struct {
	mu   sync.Mutex
	open int
	max  int
}

func (s *slotCap) acquire() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open >= s.max {
		return false
	}
	s.open++
	return true
}

func (s *slotCap) release() {
	s.mu.Lock()
	s.open--
	s.mu.Unlock()
}

func (s *slotCap) setMax(n int) {
	s.mu.Lock()
	s.max = n
	s.mu.Unlock()
}

// limitListener hands net/http only connections that got a slot of its listener's cap; one over the cap, or over
// its address's share, is closed unread and logged.
type limitListener struct {
	net.Listener
	g   *Gateway
	id  string
	cap *connCap
}

// gaveUp is an accept error the listener stopped retrying. It is no net.Error, so net/http's Serve returns it
// whether or not the error it wraps is temporary (EMFILE and ENFILE are), and never retries it itself.
type gaveUp struct{ err error }

func (e gaveUp) Error() string { return e.err.Error() }
func (e gaveUp) Unwrap() error { return e.err }

// Accept retries an accept error after a wait of acceptFirst, doubling to acceptMax, with a line for each; once
// the waits since the last accepted connection reach AcceptGiveUp it returns the error as gaveUp, and on a closed
// listener the error itself.
func (l *limitListener) Accept() (net.Conn, error) {
	var waited, wait time.Duration
	for {
		nc, err := l.Listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil, err
			}
			if waited >= AcceptGiveUp {
				return nil, gaveUp{err}
			}
			wait = min(max(2*wait, acceptFirst), acceptMax)
			l.g.log.Write(logline.New().Str("ts", l.g.ts()).Str("event", "accept_error").Str("upstream", l.id).
				Str("error", err.Error()).Int("retry_ms", int(wait/time.Millisecond)))
			select {
			case <-l.g.acceptWait(wait):
			case <-l.g.closing:
				return nil, err
			}
			waited += wait
			continue
		}
		waited, wait = 0, 0
		tc := nc.(*net.TCPConn)
		addr := peerAddr(tc)
		if event, refused := l.cap.acquire(addr); event != "" {
			l.g.limits.write(l.id, event, logline.New().Str("ts", l.g.ts()).Str("event", event).
				Str("upstream", l.id).Str("peer", peerOf(tc)).Int("refused", refused))
			tc.CloseWrite()
			tc.Close()
			continue
		}
		return &conn{TCPConn: tc, g: l.g, id: l.id, cap: l.cap, addr: addr, started: time.Now()}, nil
	}
}

func peerOf(c *net.TCPConn) string {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return a.IP.String()
	}
	return ""
}

// peerAddr is the client's IP address, the zero Addr when the socket names none.
func peerAddr(c *net.TCPConn) netip.Addr {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return a.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}

// conn is one client connection. Its first Read reads and checks the whole head before net/http sees a byte;
// a refused head is answered and logged here, and net/http gets EOF and closes quietly.
type conn struct {
	*net.TCPConn
	g *Gateway
	// id is the listener's upstream; st is the state the request is judged by, taken as its head completes
	id       string
	cap      *connCap
	addr     netip.Addr
	st       *state
	started  time.Time
	headDone bool
	pending  []byte
	head     *httphead.Head
	// requestLine and target are what the log can say about the request so far
	requestLine []byte
	target      *httphead.Target
	// body reads what follows the head once net/http hands the connection over
	body      io.Reader
	deadline  time.Time
	reset     bool
	closeOnce sync.Once
}

func (c *conn) peer() string {
	return peerOf(c.TCPConn)
}

func (c *conn) Read(p []byte) (int, error) {
	if !c.headDone {
		c.headDone = true
		if !c.readHead() {
			return 0, io.EOF
		}
	}
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	return c.TCPConn.Read(p)
}

// SetReadDeadline keeps net/http's deadline so the head read can restore it.
func (c *conn) SetReadDeadline(t time.Time) error {
	c.deadline = t
	return c.TCPConn.SetReadDeadline(t)
}

func (c *conn) SetDeadline(t time.Time) error {
	c.deadline = t
	return c.TCPConn.SetDeadline(t)
}

func (c *conn) Close() error {
	c.closeOnce.Do(func() {
		// the slot is free before the client can see the end, so a client that connects again at once is admitted
		c.cap.release(c.addr)
		if !c.reset {
			c.TCPConn.CloseWrite()
		}
		c.TCPConn.Close()
	})
	return nil
}

// readHead reads the head under one byte budget and one deadline from the connection's start; until its first
// byte arrives, the deadline is FirstByte from the start.
func (c *conn) readHead() bool {
	lx := httphead.NewLexer()
	lx.QueryPercent = func() bool {
		c.st = c.g.state.Load()
		return c.st.upstreams[c.id].cfg.Profile.TakesQuery
	}
	c.TCPConn.SetReadDeadline(c.started.Add(min(FirstByte, c.g.timeout)))
	for {
		n, err := c.TCPConn.Read(lx.Free())
		if n > 0 {
			if lx.Buffered() == 0 {
				c.TCPConn.SetReadDeadline(c.started.Add(c.g.timeout))
			}
			done, herr := lx.Advance(n)
			c.requestLine = lx.RequestLine()
			if herr != nil {
				c.target = herr.Target
				c.replyError(failure{status: herr.Status, reason: herr.Reason})
				return false
			}
			if done {
				c.head = lx.Head()
				c.target = &c.head.Target
				c.pending = lx.Bytes()
				c.TCPConn.SetReadDeadline(c.deadline)
				return true
			}
			continue
		}
		var ne net.Error
		timeout := errors.As(err, &ne) && ne.Timeout()
		switch {
		case timeout && lx.Buffered() == 0:
			c.logRequest(nil, failure{reason: "first_byte_timeout"}, 0)
		case timeout:
			c.logRequest(nil, failure{reason: "client_timeout"}, 0)
		case errors.Is(err, net.ErrClosed):
		case lx.Buffered() > 0 && err == io.EOF:
			c.replyError(failure{status: 400, reason: "syntax"})
		case lx.Buffered() > 0:
			c.logRequest(nil, failure{reason: "client_closed"}, 0)
		default:
			c.logRequest(nil, failure{reason: "quiet_close"}, 0)
		}
		return false
	}
}

// method is the request's method as far as it is known: the parsed one, else a plain token from the raw line.
func (c *conn) method() string {
	if c.target != nil {
		return c.target.Method
	}
	if m, _ := httphead.RawParts(c.requestLine); m != nil {
		return *m
	}
	return ""
}

func (c *conn) logTarget() (*string, string, []string) {
	if c.target != nil {
		m := c.target.Method
		names := c.target.QueryNames()
		if names == nil {
			names = []string{}
		}
		return &m, c.target.Path, names
	}
	m, p := httphead.RawParts(c.requestLine)
	return m, p, nil
}
