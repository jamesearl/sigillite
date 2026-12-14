// Package gateway serves an instance, one listener per upstream: each request is checked against the upstream's
// profile and grants and, when a grant allows it, rebuilt and sent with the upstream's credential. Reload swaps
// the instance while serving; the listeners are bound once, from the config the process started with.
//
// How a request is handled, refused and logged is on the Profiles and Operations pages at
// https://jamesearl.github.io/sigillite/.
package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jamesearl/sigillite/body"
	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/credential"
	"github.com/jamesearl/sigillite/httphead"
	"github.com/jamesearl/sigillite/logline"
	"github.com/jamesearl/sigillite/rules"
	"github.com/jamesearl/sigillite/upstream"
)

const (
	// ClientTimeout bounds a request head from the connection's start, and a reply from its write's start.
	ClientTimeout = 5 * time.Second
	// FirstByte bounds the wait for a connection's first byte from its start; a connection that sends nothing
	// is cut then, and one that closes before is a quiet close, as a TCP probe makes.
	FirstByte = 1 * time.Second
	// LogBurst is how many lines a listener writes each second for clients without a key matched, whatever
	// their reasons: refused connections, quiet closes and requests refused before a consumer is known. The rest
	// of that second's are counted by reason into one log_suppressed line.
	LogBurst = 20
	// AcceptGiveUp is how long a listener's accept may keep failing, counted in the waits between retries since
	// its last accepted connection, before the listener stops for good.
	AcceptGiveUp = 30 * time.Second
	// MaxUpstreamBody caps an upstream reply's body.
	MaxUpstreamBody = 1 << 20
	firstPoll       = 500 * time.Microsecond
	maxPoll         = 20 * time.Millisecond
	acceptFirst     = 5 * time.Millisecond
	acceptMax       = 1 * time.Second
)

var errorBodies = map[int]string{400: "bad_request", 401: "unauthorized", 403: "forbidden", 417: "bad_request",
	431: "bad_request", 501: "forbidden", 502: "bad_gateway", 503: "busy", 504: "timeout"}

var denyStatuses = map[int]bool{400: true, 401: true, 403: true, 417: true, 431: true, 501: true}

// Options configure a Gateway; a zero value takes its default.
type Options struct {
	Out           io.Writer
	Clock         func() time.Time
	ClientTimeout time.Duration
}

// Gateway serves one instance.
type Gateway struct {
	log        *logline.Logger
	scrub      *logline.Scrubber
	clock      func() time.Time
	timeout    time.Duration
	compare    func(a, b []byte) int
	acceptWait func(time.Duration) <-chan time.Time
	limits     *logLimits
	// caps, slots and listeners are fixed at New, one per bound upstream id; a reload changes the caps only
	caps      map[string]*connCap
	slots     map[string]*slotCap
	listeners config.Listeners
	state     atomic.Pointer[state]
	reloading sync.Mutex
	srv       *http.Server
	wg        sync.WaitGroup
	// closing ends every accept retry's wait once Shutdown starts
	closing   chan struct{}
	closeOnce sync.Once
}

// state is one loaded instance; requests hold the one they started on.
type state struct {
	inst      *config.Instance
	upstreams map[string]*upstreamState
}

type upstreamState struct {
	cfg *config.Upstream
	// removed marks a bound listener the config no longer names; cfg is then its last config, which only the
	// head's grammar reads
	removed bool
	// preferred is the upstream key tried first: 0 the current one, 1 the previous; the last that worked
	preferred atomic.Int32
}

// newState is inst's state on the bound listeners; prev, the state it replaces, gives each bound listener inst
// removes its last config.
func newState(inst *config.Instance, bound config.Listeners, prev *state) *state {
	st := &state{inst: inst, upstreams: map[string]*upstreamState{}}
	for _, u := range inst.Upstreams {
		st.upstreams[u.ID] = &upstreamState{cfg: u}
	}
	for id := range bound.Ports {
		if st.upstreams[id] == nil {
			st.upstreams[id] = &upstreamState{cfg: prev.upstreams[id].cfg, removed: true}
		}
	}
	return st
}

func upstreamKeys(inst *config.Instance) []string {
	var keys []string
	for _, u := range inst.Upstreams {
		for _, k := range []string{u.Key, u.PreviousKey} {
			if k != "" {
				keys = append(keys, k)
			}
		}
	}
	return keys
}

type connKey struct{}

// New builds a gateway for inst.
func New(inst *config.Instance, opts Options) *Gateway {
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	if opts.ClientTimeout == 0 {
		opts.ClientTimeout = ClientTimeout
	}
	g := &Gateway{clock: opts.Clock, timeout: opts.ClientTimeout, compare: subtle.ConstantTimeCompare, acceptWait: time.After,
		caps: map[string]*connCap{}, slots: map[string]*slotCap{}, listeners: inst.Listeners(),
		scrub: logline.NewScrubber(upstreamKeys(inst)), closing: make(chan struct{})}
	for _, u := range inst.Upstreams {
		g.caps[u.ID] = newConnCap(u.MaxConnections, u.MaxPerPeer)
		g.slots[u.ID] = &slotCap{max: u.InFlight}
	}
	g.state.Store(newState(inst, g.listeners, nil))
	g.log = logline.NewLogger(opts.Out, g.scrub)
	g.limits = newLogLimits(g.log, LogBurst)
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	g.srv = &http.Server{
		Handler:                      g,
		ReadHeaderTimeout:            g.timeout,
		MaxHeaderBytes:               httphead.MaxHeadBytes,
		DisableGeneralOptionsHandler: true,
		Protocols:                    &protocols,
		ErrorLog:                     log.New(serverLog{g}, "", 0),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		},
	}
	g.srv.SetKeepAlivesEnabled(false)
	return g
}

// serverLog turns net/http's own messages into scrubbed log lines.
type serverLog struct{ g *Gateway }

func (s serverLog) Write(p []byte) (int, error) {
	s.g.log.Write(logline.New().Str("ts", s.g.ts()).Str("event", "server_error").Str("message", string(p)))
	return len(p), nil
}

// ts is the log timestamp; it reads the real clock, so only the expiry check sees the injected one.
func (g *Gateway) ts() string {
	return logline.Timestamp()
}

// Log writes a record through the gateway's scrubbed logger.
func (g *Gateway) Log(r *logline.Record) {
	g.log.Write(r)
}

// Reload makes inst the state of every request evaluated from now on; requests already evaluated finish on
// theirs. Each bound listener serves its upstream id's new config, caps included, or, when inst has no
// upstream of that id, answers every request 401 upstream_removed. It returns what a restart is still needed
// for, from the listeners bound at New (config.Listeners.Restart), empty when inst applies whole. The scrubber
// keeps the keys of every state.
func (g *Gateway) Reload(inst *config.Instance) []string {
	g.reloading.Lock()
	defer g.reloading.Unlock()
	g.scrub.Add(upstreamKeys(inst))
	for _, u := range inst.Upstreams {
		if c := g.caps[u.ID]; c != nil {
			c.setMax(u.MaxConnections, u.MaxPerPeer)
			g.slots[u.ID].setMax(u.InFlight)
		}
	}
	g.state.Store(newState(inst, g.listeners, g.state.Load()))
	return g.listeners.Restart(inst.Listeners())
}

// Listen binds each upstream's listener on the instance's IPv4 host.
func (g *Gateway) Listen() (map[string]net.Listener, error) {
	out := map[string]net.Listener{}
	inst := g.state.Load().inst
	for _, u := range inst.Upstreams {
		ln, err := net.Listen("tcp4", net.JoinHostPort(inst.ListenHost, strconv.Itoa(u.ListenPort)))
		if err != nil {
			for _, l := range out {
				l.Close()
			}
			return nil, fmt.Errorf("upstream %s: listen failed", u.ID)
		}
		out[u.ID] = ln
	}
	return out, nil
}

// LogStart writes one start line per upstream.
func (g *Gateway) LogStart(listeners map[string]net.Listener) {
	now := g.clock()
	inst := g.state.Load().inst
	for _, u := range inst.Upstreams {
		var consumers []string
		for _, gr := range u.Grants {
			consumers = append(consumers, gr.Consumer)
		}
		expired := []string{}
		if inst.Expired(now) {
			expired = consumers
		}
		routes := map[string]bool{}
		labels, retired := []string{}, []string{}
		for _, gr := range u.Grants {
			for _, r := range gr.Routes {
				routes[r.ID] = true
			}
			for _, k := range gr.Keys {
				labels = append(labels, k.Label)
				if k.Retired {
					retired = append(retired, k.Label)
				}
			}
		}
		g.log.Write(logline.New().Str("ts", g.ts()).Str("event", "start").Str("upstream", u.ID).
			Str("listen", listeners[u.ID].Addr().String()).Str("target", u.Host+":"+strconv.Itoa(u.Port)).
			Str("profile", u.Profile.Name).Int("max_connections", u.MaxConnections).Strs("consumers", consumers).Strs("expired", expired).
			Int("deny_rules", len(u.Profile.Deny)).Int("granted_routes", len(routes)).Strs("keys", labels).Strs("retired", retired).
			Int("upstream_keys", len(upstreamKeys(&config.Instance{Upstreams: []*config.Upstream{u}}))))
	}
}

// Serve serves the listeners, keyed by upstream id, until Shutdown. A listener that stops before then, its
// accept failing past AcceptGiveUp or the listener closed, logs a listener_failed line and sends its error on the
// returned channel; the others keep serving. Every end after Shutdown starts is clean.
func (g *Gateway) Serve(listeners map[string]net.Listener) <-chan error {
	failed := make(chan error, len(listeners))
	for id, ln := range listeners {
		ll := &limitListener{Listener: ln, g: g, id: id, cap: g.caps[id]}
		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			err := g.srv.Serve(ll)
			select {
			case <-g.closing:
				return
			default:
			}
			g.log.Write(logline.New().Str("ts", g.ts()).Str("event", "listener_failed").Str("upstream", id).Str("error", err.Error()))
			failed <- fmt.Errorf("upstream %s: %w", id, err)
		}()
	}
	return failed
}

// Shutdown stops accepting, waits for every open connection to close or ctx to end, writes the counts of
// suppressed lines still open and logs a stop line.
func (g *Gateway) Shutdown(ctx context.Context) error {
	g.closeOnce.Do(func() { close(g.closing) })
	err := g.srv.Shutdown(ctx)
	g.wg.Wait()
	for err == nil && g.OpenConnections() > 0 {
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	g.limits.flush()
	g.log.Write(logline.New().Str("ts", g.ts()).Str("event", "stop").Int("open", g.OpenConnections()))
	return err
}

// Grace is how long Shutdown may need: a head, an upstream exchange and a reply.
func (g *Gateway) Grace() time.Duration {
	longest := time.Duration(0)
	for _, u := range g.state.Load().inst.Upstreams {
		longest = max(longest, u.Timeout)
	}
	return 2*g.timeout + longest + time.Second
}

// OpenConnections is how many connections hold a slot, on every listener.
func (g *Gateway) OpenConnections() int {
	n := 0
	for _, c := range g.caps {
		n += c.count()
	}
	return n
}

// ServeHTTP takes the connection over from net/http and answers it.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c := r.Context().Value(connKey{}).(*conn)
	defer c.Close()
	defer func() {
		if v := recover(); v != nil {
			g.log.Write(logline.New().Str("ts", g.ts()).Str("event", "handler_error").Str("upstream", c.id).
				Str("error", fmt.Sprintf("%T", v)).Str("peer", c.peer()))
		}
	}()
	_, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		panic(err)
	}
	// net/http's reader may hold bytes after the head, a body's start among them
	c.body = rw.Reader
	c.serve()
}

// failure is a refusal: status, reason and, once known, the consumer, its key's label, the upstream's status,
// the upstream key the gateway sent last and the one refused before it.
type failure struct {
	status        int
	reason        string
	consumer      *string
	key           *string
	upstream      int
	upstreamKey   *string
	upstreamRetry *string
	// decision overrides the one logRequest derives from the status: answer for a reply the gateway made itself
	decision string
}

func (c *conn) serve() {
	g, h := c.g, c.head
	st := c.st
	up := st.upstreams[c.id]
	t := h.Target
	p := up.cfg.Profile
	// a listener with no grant refuses whatever comes, before any other check
	if up.removed {
		c.replyError(failure{status: 401, reason: "upstream_removed"})
		return
	}
	if len(up.cfg.Grants) == 0 {
		c.replyError(failure{status: 401, reason: "no_grants"})
		return
	}
	// an unknown method is 501 before any credential check
	if !rules.KnownMethod(t.Method) {
		c.replyError(failure{status: 501, reason: "method"})
		return
	}
	if name, ok := p.Refuse.Form(h.Has, t.QueryNames()); ok {
		c.replyError(failure{status: 400, reason: "credential_form:" + name})
		return
	}
	if !p.TakesBody && body.Present(h.Values) {
		c.replyError(failure{status: 400, reason: "body"})
		return
	}
	presented, cf := p.Inbound.Extract(h.Values, t.Query, t.HasQuery)
	if cf != nil {
		c.replyError(failure{status: cf.Status, reason: cf.Reason})
		return
	}
	t.Query, t.HasQuery = presented.Query, presented.HasQuery
	grant, key, f := g.authenticate(st.inst, up.cfg, presented)
	if f != nil {
		c.replyError(*f)
		return
	}
	who := failure{consumer: &grant.Consumer, key: &key.Label}
	var route *config.Route
	var path, query string
	length, f := framing(h, p)
	if f == nil {
		route, path, query, f = decide(t, grant, p)
	}
	var payload []byte
	var answer *config.Answer
	if f == nil && route.Body != nil {
		payload, answer, f = c.readBody(route, length)
	}
	if answer != nil {
		c.replyFull(answer.Status, answer.Body, answer.ContentType, answer.ContentType != "",
			failure{consumer: who.consumer, key: who.key, reason: "answer:" + answer.Name, decision: "answer"})
		return
	}
	if f != nil {
		f.consumer, f.key = who.consumer, who.key
		if f.reason == body.ReasonTimeout {
			c.logRequest(nil, *f, 0)
			return
		}
		c.replyError(*f)
		return
	}
	slots := g.slots[c.id]
	if !slots.acquire() {
		who.status, who.reason = 503, "busy"
		c.failUpstream(p, who)
		return
	}
	resp, used, retried, uerr := forward(up, route.Rule.Method, path, query, grant.Consumer, accept(h), route.Body, payload)
	slots.release()
	who.upstreamKey, who.upstreamRetry = used, retried
	if uerr != nil {
		who.status, who.reason, who.upstream = uerr.Status, uerr.Reason, uerr.UpstreamStatus
		// a status the upstream chose is its reply, whatever the mode
		if uerr.Reason == "upstream_status" {
			c.replyError(who)
			return
		}
		c.failUpstream(p, who)
		return
	}
	who.upstream = resp.Status
	reply, ctype, hasCtype := resp.Body, resp.ContentType, resp.HasContentType && printable(resp.ContentType, 128)
	if route.Project != nil {
		if !jsonMedia(resp) {
			who.status, who.reason = 502, "projection_content_type"
			c.failUpstream(p, who)
			return
		}
		out, missing, perr := route.Project.Project(resp.Body)
		if perr != nil {
			who.status, who.reason = 502, perr.Reason
			c.failUpstream(p, who)
			return
		}
		reply, ctype, hasCtype = out, "application/json", true
		if missing != nil {
			who.reason = "projection_missing:" + strings.Join(missing, ",")
		}
	}
	c.replyFull(resp.Status, reply, ctype, hasCtype, who)
}

// framing is the declared length of a request to a path a body route of the profile takes, or the refusal of
// its framing; a request to any other path carries no body.
func framing(h *httphead.Head, p *config.Profile) (int, *failure) {
	if p.BodyTarget(h.Target.Method, rules.Fold(h.Target.Segments, p.PathCase)) {
		length, bf := body.Framing(h.Values)
		if bf != nil {
			return 0, &failure{status: bf.Status, reason: bf.Reason}
		}
		return length, nil
	}
	if body.Present(h.Values) {
		return 0, &failure{status: 400, reason: "body"}
	}
	return 0, nil
}

// readBody checks a body route's limit and media type, reads the declared length under the head's deadline and
// matches it: the body to forward, or the refusal. A deadline passing first is ReasonTimeout, with no reply.
func (c *conn) readBody(r *config.Route, length int) ([]byte, *config.Answer, *failure) {
	b := r.Body
	if length > b.MaxBytes {
		return nil, nil, &failure{status: 400, reason: body.ReasonTooLarge}
	}
	if mf := b.Matcher.Media(c.head.Values("Content-Type")); mf != nil {
		return nil, nil, &failure{status: mf.Status, reason: mf.Reason}
	}
	c.TCPConn.SetReadDeadline(c.started.Add(c.g.timeout))
	data, bf := body.Read(c.body, length)
	if bf != nil {
		return nil, nil, &failure{status: bf.Status, reason: bf.Reason}
	}
	out, mf := b.Matcher.Match(data)
	if mf != nil {
		for _, a := range r.Answers {
			if _, af := a.Matcher.Match(data); af == nil {
				return nil, a, nil
			}
		}
		return nil, nil, &failure{status: mf.Status, reason: mf.Reason}
	}
	return out, nil, nil
}

// jsonMedia reports whether a reply's one Content-Type names application/json, in any case, with or without
// parameters.
func jsonMedia(resp *upstream.Response) bool {
	media, _, _ := strings.Cut(resp.ContentType, ";")
	return resp.HasContentType && strings.EqualFold(strings.Trim(media, " \t"), "application/json")
}

var keyNames = [2]string{"current", "previous"}

// forward asks the upstream with the preferred key and, when it answers with one of the profile's auth
// failure statuses and a second key is configured, once more with the other; both share one deadline. A request
// with a body is asked again only when its route's body rule allows it. The key that worked is preferred from
// then on. It returns the names of the last key sent and of the key refused before it, each nil when there is
// none.
func forward(up *upstreamState, method, path, query, consumer, accept string, b *config.Body, payload []byte) (*upstream.Response, *string,
	*string, *upstream.Error) {
	cfg := up.cfg
	keys := []string{cfg.Key}
	if cfg.PreviousKey != "" {
		keys = append(keys, cfg.PreviousKey)
	}
	first := 0
	if len(keys) == 2 {
		first = int(up.preferred.Load())
	}
	order := []int{first}
	if len(keys) == 2 && (b == nil || b.Retry) {
		order = append(order, 1-first)
	}
	deadline := time.Now().Add(cfg.Timeout)
	var resp *upstream.Response
	var uerr *upstream.Error
	used, retried := 0, -1
	for n, i := range order {
		if n > 0 {
			if !(authFailure(cfg.Profile, uerr) && time.Until(deadline) > 0) {
				break
			}
			retried = used
		}
		used = i
		resp, uerr = upstream.Do(upstreamRequest(cfg, method, path, query, consumer, keys[i], accept, time.Until(deadline), b, payload))
		if uerr == nil {
			up.preferred.Store(int32(i))
			break
		}
	}
	if cfg.Profile.Outbound.Form == config.OutNone {
		return resp, nil, nil, uerr
	}
	if retried < 0 {
		return resp, &keyNames[used], nil, uerr
	}
	return resp, &keyNames[used], &keyNames[retried], uerr
}

func authFailure(p *config.Profile, e *upstream.Error) bool {
	return e.Reason == "upstream_auth" && slices.Contains(p.AuthFailure, e.UpstreamStatus)
}

// upstreamRequest is the request rebuilt from scratch: the route's method, the configured Host, the route's
// path, the canonical query, the outbound credential (a query credential after the canonical parameters), a
// sanitized Accept, no reuse and, for a body route, the matcher's body with its media type.
func upstreamRequest(cfg *config.Upstream, method, path, query, consumer, key, accept string, timeout time.Duration, b *config.Body,
	payload []byte) upstream.Request {
	out := cfg.Profile.Outbound
	header := [][2]string{{"Host", cfg.HostHeader}}
	switch out.Form {
	case config.OutHeader:
		header = append(header, [2]string{out.Header, out.Template.Render(consumer, key)})
	case config.OutQuery:
		if query != "" {
			query += "&"
		}
		query += out.Param + "=" + credential.QueryValue(key)
	}
	header = append(header, [2]string{"Accept", accept}, [2]string{"Accept-Encoding", "identity"}, [2]string{"Connection", "close"})
	if b != nil {
		header = append(header, [2]string{"Content-Type", b.Matcher.ContentType()})
	}
	return upstream.Request{Method: method, Host: cfg.Host, Port: cfg.Port, Path: path, Query: query, Timeout: timeout,
		MaxBody: MaxUpstreamBody, Header: header, Body: payload}
}

// authenticate finds the key whose digest is sha256(token). Every key of every grant of the upstream is
// compared, retired ones included, in constant time and with no early exit. A basic user is then compared with
// the grant's username, also in constant time; a retired key and an expired instance are refused after it.
func (g *Gateway) authenticate(inst *config.Instance, u *config.Upstream, p credential.Presented) (*config.Grant, *config.Key, *failure) {
	sum := sha256.Sum256([]byte(p.Token))
	presented := []byte(hex.EncodeToString(sum[:]))
	gi, ki := -1, -1
	for i, gr := range u.Grants {
		for j, k := range gr.Keys {
			match := g.compare(presented, []byte(k.Digest))
			gi = subtle.ConstantTimeSelect(match, i, gi)
			ki = subtle.ConstantTimeSelect(match, j, ki)
		}
	}
	if gi < 0 {
		return nil, nil, &failure{status: 401, reason: "unknown_token"}
	}
	grant := u.Grants[gi]
	key := grant.Keys[ki]
	refuse := func(reason string) (*config.Grant, *config.Key, *failure) {
		return nil, nil, &failure{status: 401, reason: reason, consumer: &grant.Consumer, key: &key.Label}
	}
	if p.HasUser {
		a, b := sha256.Sum256([]byte(p.User)), sha256.Sum256([]byte(grant.Username))
		if subtle.ConstantTimeCompare(a[:], b[:]) != 1 {
			return refuse("bad_username")
		}
	}
	if key.Retired {
		return refuse("retired")
	}
	if inst.Expired(g.clock()) {
		return refuse("expired")
	}
	return grant, key, nil
}

// decide is the route, upstream path and canonical query for an allowed request: the method must be one the
// grant's routes use, deny rules come first, then the grant's routes in order. The first route whose method and
// path match decides alone: one that declares no query refuses any query, a bare `?` included; one that does
// checks it (package query).
func decide(t httphead.Target, g *config.Grant, p *config.Profile) (*config.Route, string, string, *failure) {
	granted := false
	for _, r := range g.Routes {
		granted = granted || r.Rule.Method == t.Method
	}
	if !granted {
		return nil, "", "", &failure{status: 403, reason: "method"}
	}
	folded := rules.Fold(t.Segments, p.PathCase)
	for _, d := range p.Deny {
		if d.Method == t.Method && d.Match(folded) {
			return nil, "", "", &failure{status: 403, reason: "deny:" + d.Text}
		}
	}
	for _, r := range g.Routes {
		if r.Rule.Method != t.Method || !r.Rule.Match(folded) {
			continue
		}
		if r.Query == nil {
			if t.HasQuery {
				return nil, "", "", &failure{status: 403, reason: "query"}
			}
			return r, r.Rule.Rebuild(t.Segments), "", nil
		}
		canonical, qf := r.Query.Check(t.Query, t.HasQuery)
		if qf != nil {
			return nil, "", "", &failure{status: qf.Status, reason: qf.Reason}
		}
		return r, r.Rule.Rebuild(t.Segments), canonical, nil
	}
	return nil, "", "", &failure{status: 403, reason: "no_rule"}
}

// accept is the client's single Accept when printable and at most 256 bytes, else application/json.
func accept(h *httphead.Head) string {
	vs := h.Values("Accept")
	if len(vs) == 1 && printable(vs[0], 256) {
		return vs[0]
	}
	return "application/json"
}

func printable(s string, limit int) bool {
	if len(s) < 1 || len(s) > limit {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// failUpstream answers a failure of the upstream or of the gateway's own capacity, or, under the profile's close
// mode, ends the connection with nothing written, logged with status 0, so a client sees the outage a direct
// connection would show.
func (c *conn) failUpstream(p *config.Profile, f failure) {
	if p.UpstreamFailure == config.FailureClose {
		closed := 0
		c.logRequest(&closed, f, 0)
		return
	}
	c.replyError(f)
}

func (c *conn) replyError(f failure) {
	body := []byte(`{"error":"` + errorBodies[f.status] + `"}`)
	c.replyFull(f.status, body, "application/json", true, f)
}

// replyFull writes an HTTP/1.0 reply with a fixed header set, waits for the client to take it, and logs it.
// An error reply keeps its own reason; an allowed one or an answer is logged with the write's when the write
// fell short, else with its own (the paths its projection missed, the answer's name).
func (c *conn) replyFull(status int, body []byte, ctype string, hasCtype bool, f failure) {
	head := "HTTP/1.0 " + strconv.Itoa(status) + " " + http.StatusText(status) + "\r\n"
	if hasCtype {
		head += "Content-Type: " + ctype + "\r\n"
	}
	head += "Content-Length: " + strconv.Itoa(len(body)) + "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
	data := []byte(head)
	if c.method() != "HEAD" {
		data = append(data, body...)
	}
	taken, short := c.deliver(data, time.Now().Add(c.g.timeout))
	if short != "" && (f.reason == "" || status < 300 || f.decision != "") {
		f.reason = short
	}
	c.logRequest(&status, f, max(taken-len(head), 0))
}

// logRequest writes the request's line; status is nil when no reply was written, and 0 when a failure closed the
// connection by the profile's upstream_failure.
func (c *conn) logRequest(status *int, f failure, nbytes int) {
	r := logline.New().Str("ts", c.g.ts()).Str("upstream", c.id).StrPtr("consumer", f.consumer).StrPtr("key", f.key)
	method, path, names := c.logTarget()
	r.StrPtr("method", method).Path("path", path).Names("query_keys", names)
	decision := "error"
	switch {
	case status != nil && *status >= 200 && *status < 300:
		decision = "allow"
	case status != nil && denyStatuses[*status]:
		decision = "deny"
	}
	if f.decision != "" {
		decision = f.decision
	}
	r.Str("decision", decision)
	if f.reason == "" {
		r.Null("reason")
	} else {
		r.Str("reason", f.reason)
	}
	var us *int
	if f.upstream != 0 {
		us = &f.upstream
	}
	r.IntPtr("status", status).IntPtr("upstream_status", us).StrPtr("upstream_key", f.upstreamKey).
		StrPtr("upstream_retry", f.upstreamRetry).Int("bytes", nbytes)
	r.Ms("ms", math.Round(float64(time.Since(c.started))/float64(time.Millisecond)*10)/10)
	// a line with no consumer is one any client can cause
	if f.consumer == nil {
		c.g.limits.write(c.id, f.reason, r)
		return
	}
	c.g.log.Write(r)
}
