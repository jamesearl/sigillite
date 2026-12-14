// Package config loads and validates an instance config and the profiles it names. Loading fails closed: an
// unknown or missing key, a value off its grammar, a route a deny rule covers, a digest used twice or a secret
// file off its format is an error, and no error quotes a secret.
//
// The config and profile formats are on the Configuration and Profiles pages at https://jamesearl.github.io/sigillite/.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jamesearl/sigillite/body"
	"github.com/jamesearl/sigillite/credential"
	"github.com/jamesearl/sigillite/matcher"
	"github.com/jamesearl/sigillite/projection"
	"github.com/jamesearl/sigillite/query"
	"github.com/jamesearl/sigillite/rules"
)

const (
	maxFileBytes    = 1 << 20
	minKeyBytes     = 16
	maxKeyBytes     = 4096
	defaultMaxConns = 16
	defaultInFlight = 8
	defaultTimeout  = 5 * time.Second
	maxQueryParams  = 32
	maxQueryName    = 64
	maxPatternBytes = 256
	maxPatternNodes = 2048
)

// Error is a config fault.
type Error struct {
	msg string
}

func (e *Error) Error() string { return e.msg }

func fail(format string, args ...any) error {
	return &Error{msg: fmt.Sprintf(format, args...)}
}

// Reader reads a file named by the config.
type Reader func(path string) ([]byte, error)

// ReadFile reads a regular file of at most 1 MiB. The open never waits for a fifo's writer, and anything but a
// regular file (a fifo, a device, a directory) is an error.
func ReadFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, errors.New("file larger than 1 MiB")
	}
	return data, nil
}

// Instance is a validated instance config.
type Instance struct {
	ListenHost string
	// MaxConnections is the process's total, the sum of the upstreams' caps at most.
	MaxConnections int
	// Expires is shared by every grant of the instance.
	Expires   time.Time
	Upstreams []*Upstream
}

// Expired reports whether the instance's grants have expired at now.
func (i *Instance) Expired(now time.Time) bool {
	return !now.Before(i.Expires)
}

// Upstream is one upstream with its listener, credential and grants.
type Upstream struct {
	ID         string
	Profile    *Profile
	ListenPort int
	Host       string
	Port       int
	HostHeader string
	// Key is the current upstream key and PreviousKey the one it replaces, both empty for the none form; the
	// gateway retries an upstream auth failure once with the other.
	Key         string
	PreviousKey string
	InFlight    int
	Timeout     time.Duration
	// MaxConnections is the listener's own connection cap, and MaxPerPeer the part of it one client address may
	// hold, 0 for no limit of its own.
	MaxConnections int
	MaxPerPeer     int
	Grants         []*Grant
}

// Grant is a consumer's access to one upstream, by one key or, during a rotation, two.
type Grant struct {
	Consumer string
	// Username is the user the basic inbound form must present.
	Username string
	Keys     []*Key
	Routes   []*Route
}

// Key is one consumer key of a grant, known by its digest and logged by its label.
type Key struct {
	N int
	// Label is <consumer>/<upstream>#<n>.
	Label   string
	Digest  string
	Retired bool
}

// Profile is everything app-specific about an upstream.
type Profile struct {
	Name     string
	PathCase rules.Case
	// QueryCase is how query names compare: path_case unless query_case says otherwise.
	QueryCase rules.Case
	// TakesQuery is set when a route declares a query, so a request's query may carry `%`.
	TakesQuery bool
	// TakesBody is set when a route has a body rule, so a request's framing is judged once its key is known.
	TakesBody bool
	// KeyPattern is nil for the none outbound form.
	KeyPattern *regexp.Regexp
	Inbound    credential.Inbound
	Refuse     credential.Refuse
	Outbound   Outbound
	// AuthFailure are the upstream statuses that mean its credential failed (default 401).
	AuthFailure []int
	// UpstreamFailure is how a failure of the upstream or of the gateway's own capacity reaches the client.
	UpstreamFailure FailureMode
	Deny            []rules.Rule
	Routes          map[string]*Route
}

// FailureMode is a profile's upstream_failure.
type FailureMode int

// The upstream_failure modes.
const (
	// FailureReply answers a failure 502, 503 or 504 with a JSON error body.
	FailureReply FailureMode = iota
	// FailureClose ends the client connection with nothing written.
	FailureClose
)

// The outbound forms.
const (
	OutHeader = "header"
	OutQuery  = "query"
	OutNone   = "none"
)

// Outbound is how the upstream credential is sent: a header rendered from a template, a query parameter
// appended to the canonical query (discouraged), or nothing.
type Outbound struct {
	Form     string
	Header   string
	Template credential.Template
	Param    string
}

// Route is a named allow rule. Query is nil when the route takes no query, Project when its replies pass as
// they come, Body when it takes no request body, Answers when the gateway answers none of its bodies itself.
type Route struct {
	ID      string
	Rule    rules.Rule
	Query   *query.Spec
	Project *projection.Spec
	Body    *Body
	Answers []*Answer
}

// Body is a route's request body rule.
type Body struct {
	Matcher matcher.Matcher
	// MaxBytes is the largest Content-Length the route takes.
	MaxBytes int
	// Retry lets a request be sent again with the other upstream key after an upstream auth failure.
	Retry bool
}

// Answer is a reply the gateway gives itself to a body its route's own shape refuses and Matcher takes.
type Answer struct {
	Name    string
	Matcher *matcher.Shape
	Status  int
	// ContentType is the reply's Content-Type, empty for none.
	ContentType string
	Body        []byte
}

// The bounds of a route's answers.
const (
	MaxAnswers          = 8
	MaxAnswerBody       = 4096
	MaxAnswerMediaBytes = 128
)

var (
	answerRE   = regexp.MustCompile(`^[a-z0-9_]{1,24}$`)
	mediaToken = "[!#$%&'*+.^_`|~0-9A-Za-z-]+"
	// a media type: spaces or tabs around each ;
	mediaRE = regexp.MustCompile(`^` + mediaToken + `/` + mediaToken + `(?:[ \t]*;[ \t]*` + mediaToken + `=(?:` + mediaToken +
		`|"(?:[\x20\x21\x23-\x5b\x5d-\x7e]|\\[\x20-\x7e])*"))*$`)
)

// BodyTarget reports whether any route of the profile that takes a body, whoever it is granted to, matches a
// request's method and its path's segments folded by the profile's path case.
func (p *Profile) BodyTarget(method string, folded []string) bool {
	for _, r := range p.Routes {
		if r.Body != nil && r.Rule.Method == method && r.Rule.Match(folded) {
			return true
		}
	}
	return false
}

var (
	idRE = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	// upstream and consumer ids stay under the log's 32-character redaction, so a key label is never redacted
	shortIDRE  = regexp.MustCompile(`^[a-z0-9-]{1,24}$`)
	profNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,63}$`)
	hostLabel  = `[a-z0-9]([a-z0-9-]*[a-z0-9])?`
	hostRE     = regexp.MustCompile(`^` + hostLabel + `(\.` + hostLabel + `)*$`)
	paramRE    = regexp.MustCompile(`^[A-Za-z]+$`)
	hex64RE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	expiresRE  = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.([0-9]{1,6}))?Z$`)
	integerRE  = regexp.MustCompile(`^(0|[1-9][0-9]{0,9})$`)
	numberRE   = regexp.MustCompile(`^(0|[1-9][0-9]{0,9})(\.[0-9]{1,9})?$`)
	ipv4Octet  = `(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])`
	ipv4RE     = regexp.MustCompile(`^` + ipv4Octet + `(\.` + ipv4Octet + `){3}$`)
)

// fields checks that v is an object with every required key, any of the optional keys and nothing else.
func fields(v any, where string, required, optional []string) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fail("%s: want an object", where)
	}
	allowed := map[string]bool{}
	for _, k := range required {
		allowed[k] = true
		if _, ok := m[k]; !ok {
			return nil, fail("%s: missing %q", where, k)
		}
	}
	for _, k := range optional {
		allowed[k] = true
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !allowed[k] {
			return nil, fail("%s: unknown key %q", where, k)
		}
	}
	return m, nil
}

func str(v any, where string) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", fail("%s: want a string", where)
	}
	return s, nil
}

func matching(v any, re *regexp.Regexp, where string) (string, error) {
	s, err := str(v, where)
	if err != nil {
		return "", err
	}
	if !re.MatchString(s) {
		return "", fail("%s: invalid", where)
	}
	return s, nil
}

func integer(v any, where string, lo, hi int) (int, error) {
	n, ok := v.(json.Number)
	if !ok || !integerRE.MatchString(string(n)) {
		return 0, fail("%s: want an integer", where)
	}
	i, _ := strconv.Atoi(string(n))
	if i < lo || i > hi {
		return 0, fail("%s: want %d to %d", where, lo, hi)
	}
	return i, nil
}

func optionalInteger(m map[string]any, key, where string, lo, hi, def int) (int, error) {
	v, ok := m[key]
	if !ok {
		return def, nil
	}
	return integer(v, where, lo, hi)
}

func list(v any, where string) ([]any, error) {
	l, ok := v.([]any)
	if !ok || len(l) == 0 {
		return nil, fail("%s: want a non-empty list", where)
	}
	return l, nil
}

func anyList(v any, where string) ([]any, error) {
	l, ok := v.([]any)
	if !ok {
		return nil, fail("%s: want a list", where)
	}
	return l, nil
}

func stringList(v any, where string) ([]string, error) {
	l, ok := v.([]any)
	if !ok {
		return nil, fail("%s: want a list", where)
	}
	out := make([]string, len(l))
	for i, x := range l {
		s, err := str(x, fmt.Sprintf("%s[%d]", where, i))
		if err != nil {
			return nil, err
		}
		out[i] = s
	}
	return out, nil
}

func absPath(v any, where string) (string, error) {
	s, err := str(v, where)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(s, "/") {
		return "", fail("%s: want an absolute path", where)
	}
	return s, nil
}

// secret reads a secret file and drops one trailing newline. Errors never quote the file; a missing file's
// error ends with hint when one is given.
func secret(read Reader, path, where, hint string) (string, error) {
	data, err := read(path)
	if err != nil {
		if hint != "" && errors.Is(err, fs.ErrNotExist) {
			return "", fail("%s: unreadable: missing; %s", where, hint)
		}
		return "", fail("%s: unreadable", where)
	}
	data = bytes.TrimSuffix(data, []byte("\n"))
	if len(data) > maxKeyBytes {
		return "", fail("%s: malformed", where)
	}
	return string(data), nil
}

func expiry(v any, where string) (time.Time, error) {
	s, err := str(v, where)
	if err != nil {
		return time.Time{}, err
	}
	m := expiresRE.FindStringSubmatch(s)
	if m == nil {
		return time.Time{}, fail("%s: want RFC 3339 UTC like 2031-01-31T00:00:00Z", where)
	}
	n := make([]int, 6)
	for i := range n {
		n[i], _ = strconv.Atoi(m[i+1])
	}
	frac := 0
	if m[8] != "" {
		frac, _ = strconv.Atoi((m[8] + "00000")[:6])
	}
	t := time.Date(n[0], time.Month(n[1]), n[2], n[3], n[4], n[5], frac*1000, time.UTC)
	if t.Year() != n[0] || int(t.Month()) != n[1] || t.Day() != n[2] || t.Hour() != n[3] || t.Minute() != n[4] ||
		t.Second() != n[5] {
		return time.Time{}, fail("%s: not a valid time", where)
	}
	return t, nil
}

// Load reads and validates the instance config at path, the profiles and the secret files it names.
func Load(path string, read Reader) (*Instance, error) {
	data, err := read(path)
	if err != nil {
		return nil, fail("config file unreadable")
	}
	return Parse(data, read)
}

// Parse validates an instance config and reads the files it names.
func Parse(data []byte, read Reader) (*Instance, error) {
	v, err := decodeStrict(data)
	if err != nil {
		return nil, fail("config: %v", err)
	}
	top, err := fields(v, "config", []string{"listen_host", "expires", "profiles", "upstreams"}, []string{"max_connections"})
	if err != nil {
		return nil, err
	}
	inst := &Instance{}
	if inst.ListenHost, err = matching(top["listen_host"], ipv4RE, "listen_host"); err != nil {
		return nil, err
	}
	if inst.MaxConnections, err = optionalInteger(top, "max_connections", "max_connections", 1, 4096, defaultMaxConns); err != nil {
		return nil, err
	}
	if inst.Expires, err = expiry(top["expires"], "expires"); err != nil {
		return nil, err
	}
	profiles, err := loadProfiles(top["profiles"], read)
	if err != nil {
		return nil, err
	}
	ups, err := list(top["upstreams"], "upstreams")
	if err != nil {
		return nil, err
	}
	ids, ports, digests := map[string]bool{}, map[int]bool{}, map[string]bool{}
	for i, raw := range ups {
		u, err := parseUpstream(raw, fmt.Sprintf("upstreams[%d]", i), profiles, read)
		if err != nil {
			return nil, err
		}
		if ids[u.ID] {
			return nil, fail("upstream %s: duplicate id", u.ID)
		}
		if ports[u.ListenPort] {
			return nil, fail("upstream %s: listen_port %d used twice", u.ID, u.ListenPort)
		}
		ids[u.ID], ports[u.ListenPort] = true, true
		for _, g := range u.Grants {
			for _, k := range g.Keys {
				if digests[k.Digest] {
					return nil, fail("%s: digest used by another key", k.Label)
				}
				digests[k.Digest] = true
			}
		}
		inst.Upstreams = append(inst.Upstreams, u)
	}
	if err := shareConnections(inst); err != nil {
		return nil, err
	}
	return inst, nil
}

// shareConnections checks the upstreams' own caps against the instance's total, gives each upstream without one
// an equal share, rounded down, of what the others leave, and checks each per-peer cap against its listener's.
func shareConnections(inst *Instance) error {
	set, unset := 0, 0
	for _, u := range inst.Upstreams {
		if u.MaxConnections == 0 {
			unset++
		} else {
			set += u.MaxConnections
		}
	}
	if set > inst.MaxConnections {
		return fail("the upstreams' max_connections sum to %d, above the instance's max_connections %d", set, inst.MaxConnections)
	}
	if unset > 0 {
		share := (inst.MaxConnections - set) / unset
		if share < 1 {
			return fail("max_connections %d leaves no connection for each of the %d upstreams without their own", inst.MaxConnections, unset)
		}
		for _, u := range inst.Upstreams {
			if u.MaxConnections == 0 {
				u.MaxConnections = share
			}
		}
	}
	for _, u := range inst.Upstreams {
		if u.MaxPerPeer > u.MaxConnections {
			return fail("upstream %s: max_connections_per_peer %d above its max_connections %d", u.ID, u.MaxPerPeer, u.MaxConnections)
		}
	}
	return nil
}

func loadProfiles(v any, read Reader) (map[string]*Profile, error) {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return nil, fail("profiles: want a non-empty object")
	}
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	out := map[string]*Profile{}
	for _, name := range names {
		if !idRE.MatchString(name) {
			return nil, fail("profiles: name %q invalid", name)
		}
		path, err := absPath(m[name], "profiles."+name)
		if err != nil {
			return nil, err
		}
		data, err := read(path)
		if err != nil {
			return nil, fail("profile %s: unreadable", name)
		}
		p, err := ParseProfile(data)
		if err != nil {
			return nil, fail("profile %s: %v", name, err)
		}
		out[name] = p
	}
	return out, nil
}

func parseUpstream(raw any, where string, profiles map[string]*Profile, read Reader) (*Upstream, error) {
	m, err := fields(raw, where, []string{"id", "profile", "listen_port", "target", "grants"},
		[]string{"host_header", "in_flight", "timeout_s", "max_connections", "max_connections_per_peer", "key_file", "previous_key_file"})
	if err != nil {
		return nil, err
	}
	u := &Upstream{}
	if u.ID, err = matching(m["id"], shortIDRE, where+".id"); err != nil {
		return nil, err
	}
	where = "upstream " + u.ID
	pname, err := str(m["profile"], where+".profile")
	if err != nil {
		return nil, err
	}
	if u.Profile = profiles[pname]; u.Profile == nil {
		return nil, fail("%s: unknown profile %q", where, pname)
	}
	if u.ListenPort, err = integer(m["listen_port"], where+".listen_port", 1, 65535); err != nil {
		return nil, err
	}
	target, err := fields(m["target"], where+".target", []string{"host", "port"}, nil)
	if err != nil {
		return nil, err
	}
	if u.Host, err = hostname(target["host"], where+".target.host"); err != nil {
		return nil, err
	}
	if u.Port, err = integer(target["port"], where+".target.port", 1, 65535); err != nil {
		return nil, err
	}
	u.HostHeader = u.Host + ":" + strconv.Itoa(u.Port)
	if v, ok := m["host_header"]; ok {
		if u.HostHeader, err = hostHeader(v, where+".host_header"); err != nil {
			return nil, err
		}
	}
	if u.InFlight, err = optionalInteger(m, "in_flight", where+".in_flight", 1, 1024, defaultInFlight); err != nil {
		return nil, err
	}
	// 0 until shareConnections gives an upstream without its own cap its share
	if u.MaxConnections, err = optionalInteger(m, "max_connections", where+".max_connections", 1, 4096, 0); err != nil {
		return nil, err
	}
	if u.MaxPerPeer, err = optionalInteger(m, "max_connections_per_peer", where+".max_connections_per_peer", 1, 4096, 0); err != nil {
		return nil, err
	}
	u.Timeout = defaultTimeout
	if v, ok := m["timeout_s"]; ok {
		if u.Timeout, err = seconds(v, where+".timeout_s"); err != nil {
			return nil, err
		}
	}
	if err := upstreamKeys(m, u, read, where); err != nil {
		return nil, err
	}
	grants, err := anyList(m["grants"], where+".grants")
	if err != nil {
		return nil, err
	}
	consumers := map[string]bool{}
	for i, g := range grants {
		grant, err := parseGrant(g, fmt.Sprintf("%s.grants[%d]", where, i), u, read)
		if err != nil {
			return nil, err
		}
		if consumers[grant.Consumer] {
			return nil, fail("%s: consumer %s granted twice", where, grant.Consumer)
		}
		consumers[grant.Consumer] = true
		u.Grants = append(u.Grants, grant)
	}
	return u, nil
}

// upstreamKeys reads key_file and previous_key_file: both absent for the none form, else the first required.
func upstreamKeys(m map[string]any, u *Upstream, read Reader, where string) error {
	_, hasKey := m["key_file"]
	_, hasPrevious := m["previous_key_file"]
	if u.Profile.Outbound.Form == OutNone {
		if hasKey || hasPrevious {
			return fail("%s: the profile sends no credential, so key_file and previous_key_file must be absent", where)
		}
		return nil
	}
	if !hasKey {
		return fail("%s: missing %q", where, "key_file")
	}
	var err error
	if u.Key, err = upstreamKeyFile(m["key_file"], read, u.Profile, where+".key_file"); err != nil {
		return err
	}
	if !hasPrevious {
		return nil
	}
	if u.PreviousKey, err = upstreamKeyFile(m["previous_key_file"], read, u.Profile, where+".previous_key_file"); err != nil {
		return err
	}
	if u.PreviousKey == u.Key {
		return fail("%s: previous_key_file holds the current key", where)
	}
	return nil
}

func upstreamKeyFile(v any, read Reader, p *Profile, where string) (string, error) {
	path, err := absPath(v, where)
	if err != nil {
		return "", err
	}
	return readUpstreamKey(read, path, p, where)
}

func hostname(v any, where string) (string, error) {
	s, err := str(v, where)
	if err != nil {
		return "", err
	}
	if len(s) < 1 || len(s) > 253 || !hostRE.MatchString(s) {
		return "", fail("%s: invalid", where)
	}
	return s, nil
}

func hostHeader(v any, where string) (string, error) {
	s, err := str(v, where)
	if err != nil {
		return "", err
	}
	host, port, hasPort := strings.Cut(s, ":")
	if _, err := hostname(host, where); err != nil {
		return "", err
	}
	if hasPort {
		if _, err := integer(json.Number(port), where, 1, 65535); err != nil {
			return "", err
		}
	}
	return s, nil
}

func seconds(v any, where string) (time.Duration, error) {
	n, ok := v.(json.Number)
	if !ok || !numberRE.MatchString(string(n)) {
		return 0, fail("%s: want a number of seconds", where)
	}
	f, _ := strconv.ParseFloat(string(n), 64)
	if f < 0.001 || f > 300 {
		return 0, fail("%s: want 0.001 to 300", where)
	}
	return time.Duration(math.Round(f * float64(time.Second))), nil
}

// readUpstreamKey reads the upstream key. Besides the profile's pattern it must be printable ASCII without `"`,
// `\` or a space, so no pattern can let it break the header it is written into.
func readUpstreamKey(read Reader, path string, p *Profile, where string) (string, error) {
	key, err := secret(read, path, where, "")
	if err != nil {
		return "", err
	}
	if len(key) < minKeyBytes || !p.KeyPattern.MatchString(key) {
		return "", fail("%s: malformed", where)
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e || key[i] == '"' || key[i] == '\\' {
			return "", fail("%s: malformed", where)
		}
	}
	return key, nil
}

func parseGrant(raw any, where string, u *Upstream, read Reader) (*Grant, error) {
	m, err := fields(raw, where, []string{"consumer", "routes"}, []string{"digest_file", "keys", "username"})
	if err != nil {
		return nil, err
	}
	g := &Grant{}
	if g.Consumer, err = matching(m["consumer"], shortIDRE, where+".consumer"); err != nil {
		return nil, err
	}
	where = where + " (" + g.Consumer + ")"
	if g.Keys, err = grantKeys(m, where, g.Consumer+"/"+u.ID, read); err != nil {
		return nil, err
	}
	user, hasUser := m["username"]
	switch {
	case u.Profile.Inbound.Form == credential.FormBasic && !hasUser:
		return nil, fail("%s: missing %q, which the basic form needs", where, "username")
	case u.Profile.Inbound.Form != credential.FormBasic && hasUser:
		return nil, fail("%s: username is for the basic form only", where)
	case hasUser:
		if g.Username, err = username(user, where+".username"); err != nil {
			return nil, err
		}
	}
	names, err := list(m["routes"], where+".routes")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i, n := range names {
		id, err := str(n, fmt.Sprintf("%s.routes[%d]", where, i))
		if err != nil {
			return nil, err
		}
		r := u.Profile.Routes[id]
		if r == nil {
			return nil, fail("%s: unknown route %q", where, id)
		}
		if seen[id] {
			return nil, fail("%s: route %q listed twice", where, id)
		}
		seen[id] = true
		g.Routes = append(g.Routes, r)
	}
	return g, nil
}

// grantKeys reads either digest_file, one key numbered 1, or keys, one or two entries {n, digest_file,
// retired?} with distinct n. Labels are <consumer>/<upstream>#<n>.
func grantKeys(m map[string]any, where, prefix string, read Reader) ([]*Key, error) {
	file, hasFile := m["digest_file"]
	entries, hasKeys := m["keys"]
	if hasFile == hasKeys {
		return nil, fail("%s: want exactly one of digest_file and keys", where)
	}
	if hasFile {
		k, err := grantKey(file, 1, where+".digest_file", prefix, read)
		return []*Key{k}, err
	}
	l, err := list(entries, where+".keys")
	if err != nil {
		return nil, err
	}
	if len(l) > 2 {
		return nil, fail("%s.keys: at most two keys", where)
	}
	var out []*Key
	for i, e := range l {
		at := fmt.Sprintf("%s.keys[%d]", where, i)
		em, err := fields(e, at, []string{"n", "digest_file"}, []string{"retired"})
		if err != nil {
			return nil, err
		}
		n, err := integer(em["n"], at+".n", 1, maxKeyN)
		if err != nil {
			return nil, err
		}
		if len(out) == 1 && out[0].N == n {
			return nil, fail("%s.n: %d used twice", at, n)
		}
		k, err := grantKey(em["digest_file"], n, at+".digest_file", prefix, read)
		if err != nil {
			return nil, err
		}
		if r, ok := em["retired"]; ok {
			if k.Retired, ok = r.(bool); !ok {
				return nil, fail("%s.retired: want true or false", at)
			}
		}
		out = append(out, k)
	}
	return out, nil
}

const revokeHint = "to revoke a key, mark it retired or remove its grant, and delete its file once that edit is applied"

func grantKey(v any, n int, where, prefix string, read Reader) (*Key, error) {
	path, err := absPath(v, where)
	if err != nil {
		return nil, err
	}
	k := &Key{N: n, Label: prefix + "#" + strconv.Itoa(n)}
	if k.Digest, err = secret(read, path, where, revokeHint); err != nil {
		return nil, err
	}
	if !hex64RE.MatchString(k.Digest) {
		return nil, fail("%s: malformed", where)
	}
	return k, nil
}

// username is 1 to 64 bytes of printable ASCII without `:`, which the basic form splits at.
func username(v any, where string) (string, error) {
	s, err := str(v, where)
	if err != nil {
		return "", err
	}
	if len(s) < 1 || len(s) > 64 {
		return "", fail("%s: want 1 to 64 bytes", where)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e || s[i] == ':' {
			return "", fail("%s: want printable ASCII without a colon", where)
		}
	}
	return s, nil
}

// ParseProfile validates a profile document.
func ParseProfile(data []byte) (*Profile, error) {
	v, err := decodeStrict(data)
	if err != nil {
		return nil, fail("%v", err)
	}
	m, err := fields(v, "profile", []string{"name", "path_case", "inbound", "refuse", "outbound", "deny", "routes"},
		[]string{"key_pattern", "auth_failure_statuses", "query_case", "upstream_failure"})
	if err != nil {
		return nil, err
	}
	p := &Profile{}
	if p.Name, err = matching(m["name"], profNameRE, "name"); err != nil {
		return nil, err
	}
	if p.PathCase, err = caseOf(m["path_case"], "path_case"); err != nil {
		return nil, err
	}
	p.QueryCase = p.PathCase
	if v, ok := m["query_case"]; ok {
		if p.QueryCase, err = caseOf(v, "query_case"); err != nil {
			return nil, err
		}
	}
	if v, ok := m["upstream_failure"]; ok {
		switch v {
		case "reply":
		case "close":
			p.UpstreamFailure = FailureClose
		default:
			return nil, fail("upstream_failure: want reply or close")
		}
	}
	if err := parseInbound(m["inbound"], p); err != nil {
		return nil, err
	}
	if err := parseRefuse(m["refuse"], p); err != nil {
		return nil, err
	}
	if err := parseOutbound(m["outbound"], p); err != nil {
		return nil, err
	}
	if err := keyFields(m, p); err != nil {
		return nil, err
	}
	deny, err := list(m["deny"], "deny")
	if err != nil {
		return nil, err
	}
	texts := map[string]bool{}
	for i, d := range deny {
		text, err := str(d, fmt.Sprintf("deny[%d]", i))
		if err != nil {
			return nil, err
		}
		r, err := rules.Parse(text, true, p.PathCase)
		if err != nil || !rules.KnownMethod(r.Method) {
			return nil, fail("deny rule %q: want METHOD /Segment/Segment, the method one of GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS", text)
		}
		if texts[text] {
			return nil, fail("deny rule %q listed twice", text)
		}
		texts[text] = true
		p.Deny = append(p.Deny, r)
	}
	return p, parseRoutes(m["routes"], p)
}

func caseOf(v any, where string) (rules.Case, error) {
	switch v {
	case "insensitive":
		return rules.Insensitive, nil
	case "sensitive":
		return rules.Sensitive, nil
	}
	return 0, fail("%s: want insensitive or sensitive", where)
}

// fullmatch compiles a pattern that must match a whole value. It is compiled alone first: a pattern whose
// parentheses would close the anchor group early fails there.
func fullmatch(text string) (*regexp.Regexp, error) {
	if _, err := regexp.Compile(text); err != nil {
		return nil, err
	}
	return regexp.Compile(`^(?:` + text + `)$`)
}

// keyFields reads key_pattern and auth_failure_statuses: both absent for the none outbound form; else the
// pattern is required and the statuses default to 401.
func keyFields(m map[string]any, p *Profile) error {
	pattern, hasPattern := m["key_pattern"]
	statuses, hasStatuses := m["auth_failure_statuses"]
	if p.Outbound.Form == OutNone {
		if hasPattern || hasStatuses {
			return fail("outbound none sends no key: key_pattern and auth_failure_statuses must be absent")
		}
		return nil
	}
	if !hasPattern {
		return fail("profile: missing %q", "key_pattern")
	}
	text, err := str(pattern, "key_pattern")
	if err != nil {
		return err
	}
	if text == "" {
		return fail("key_pattern: empty")
	}
	if p.KeyPattern, err = fullmatch(text); err != nil {
		return fail("key_pattern: not a valid regular expression")
	}
	p.AuthFailure = []int{401}
	if !hasStatuses {
		return nil
	}
	l, err := list(statuses, "auth_failure_statuses")
	if err != nil {
		return err
	}
	p.AuthFailure = nil
	for i, x := range l {
		n, err := integer(x, fmt.Sprintf("auth_failure_statuses[%d]", i), 401, 403)
		if err != nil || n == 402 {
			return fail("auth_failure_statuses[%d]: want 401 or 403", i)
		}
		if slices.Contains(p.AuthFailure, n) {
			return fail("auth_failure_statuses: %d listed twice", n)
		}
		p.AuthFailure = append(p.AuthFailure, n)
	}
	return nil
}

// inboundFields are the keys each inbound form takes besides form: required, then optional.
var inboundFields = map[string][2][]string{
	credential.FormHeader:       {{"header"}, {"scheme"}},
	credential.FormSchemeParams: {{"header", "scheme", "param"}, nil},
	credential.FormQuery:        {{"param"}, nil},
	credential.FormBasic:        {nil, nil},
}

func parseInbound(v any, p *Profile) error {
	form, err := formOf(v, "inbound", inboundFields)
	if err != nil {
		return err
	}
	keys := inboundFields[form]
	m, err := fields(v, "inbound", append([]string{"form"}, keys[0]...), keys[1])
	if err != nil {
		return err
	}
	in := credential.Inbound{Form: form}
	if form == credential.FormBasic {
		in.Header, in.Scheme = "Authorization", "Basic"
	}
	if _, ok := m["header"]; ok {
		if in.Header, err = token(m["header"], "inbound.header"); err != nil {
			return err
		}
	}
	if _, ok := m["scheme"]; ok {
		if in.Scheme, err = token(m["scheme"], "inbound.scheme"); err != nil {
			return err
		}
	}
	switch form {
	case credential.FormSchemeParams:
		in.Param, err = matching(m["param"], paramRE, "inbound.param")
	case credential.FormQuery:
		in.Param, err = queryParam(m["param"], "inbound.param")
	}
	p.Inbound = in
	return err
}

// formOf is the form of a credential object, one of the keys of forms.
func formOf[T any](v any, where string, forms map[string]T) (string, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return "", fail("%s: want an object", where)
	}
	form, _ := m["form"].(string)
	if _, ok := forms[form]; !ok {
		names := make([]string, 0, len(forms))
		for n := range forms {
			names = append(names, n)
		}
		sort.Strings(names)
		return "", fail("%s.form: want one of %s", where, strings.Join(names, ", "))
	}
	return form, nil
}

func queryParam(v any, where string) (string, error) {
	s, err := str(v, where)
	if err != nil {
		return "", err
	}
	if !credential.QueryName(s) {
		return "", fail("%s: want [A-Za-z0-9_.-]+", where)
	}
	return s, nil
}

func token(v any, where string) (string, error) {
	s, err := str(v, where)
	if err != nil {
		return "", err
	}
	if !credential.Token(s) {
		return "", fail("%s: want a token", where)
	}
	return s, nil
}

func parseRefuse(v any, p *Profile) error {
	m, err := fields(v, "refuse", []string{"headers", "query"}, nil)
	if err != nil {
		return err
	}
	headers, err := stringList(m["headers"], "refuse.headers")
	if err != nil {
		return err
	}
	query, err := stringList(m["query"], "refuse.query")
	if err != nil {
		return err
	}
	if p.Refuse, err = credential.NewRefuse(headers, query); err != nil {
		return fail("refuse: %v", err)
	}
	// both are tokens or query names, so these folds are the ASCII ones
	for _, h := range headers {
		if p.Inbound.Header != "" && strings.EqualFold(h, p.Inbound.Header) {
			return fail("refuse.headers: lists the inbound header")
		}
	}
	for _, q := range query {
		if p.Inbound.Form == credential.FormQuery && strings.EqualFold(q, p.Inbound.Param) {
			return fail("refuse.query: lists the inbound parameter")
		}
	}
	return nil
}

var outboundFields = map[string][]string{OutHeader: {"header", "template"}, OutQuery: {"param"}, OutNone: nil}

func parseOutbound(v any, p *Profile) error {
	form, err := formOf(v, "outbound", outboundFields)
	if err != nil {
		return err
	}
	m, err := fields(v, "outbound", append([]string{"form"}, outboundFields[form]...), nil)
	if err != nil {
		return err
	}
	p.Outbound = Outbound{Form: form}
	switch form {
	case OutHeader:
		if p.Outbound.Header, err = token(m["header"], "outbound.header"); err != nil {
			return err
		}
		if credential.ReservedHeader(p.Outbound.Header) {
			return fail("outbound.header: the gateway writes it, or it is hop-by-hop or framing")
		}
		tpl, err := str(m["template"], "outbound.template")
		if err != nil {
			return err
		}
		if p.Outbound.Template, err = credential.ParseTemplate(tpl); err != nil {
			return fail("outbound.template: %v", err)
		}
	case OutQuery:
		p.Outbound.Param, err = queryParam(m["param"], "outbound.param")
	}
	return err
}

func parseRoutes(v any, p *Profile) error {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return fail("routes: want a non-empty object")
	}
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	p.Routes = map[string]*Route{}
	for _, id := range ids {
		if !idRE.MatchString(id) {
			return fail("routes: id %q invalid", id)
		}
		where := "route " + id
		rm, err := fields(m[id], where, []string{"method", "path"}, []string{"query", "response", "body", "answers"})
		if err != nil {
			return err
		}
		method, err := str(rm["method"], where+".method")
		if err != nil {
			return err
		}
		path, err := str(rm["path"], where+".path")
		if err != nil {
			return err
		}
		r, err := rules.New(method, path, false, p.PathCase)
		_, hasBody := rm["body"]
		if err != nil || !(method == "GET" || method == "POST" && hasBody) {
			return fail("%s: want method GET, or POST with a body rule, and a path of literal and * segments", where)
		}
		for _, d := range p.Deny {
			if d.Method == r.Method && d.Covers(r) {
				return fail("%s: %s is covered by deny rule %s", where, r.Text, d.Text)
			}
		}
		route := &Route{ID: id, Rule: r}
		if q, ok := rm["query"]; ok {
			if route.Query, err = parseQuery(q, where+".query", p); err != nil {
				return err
			}
			p.TakesQuery = true
		}
		if v, ok := rm["response"]; ok {
			if route.Project, err = parseResponse(v, where+".response"); err != nil {
				return err
			}
		}
		if hasBody {
			if route.Body, err = parseBody(rm["body"], where+".body"); err != nil {
				return err
			}
			if _, docs := route.Body.Matcher.(*matcher.Documents); docs && method == "GET" {
				return fail("%s: a GET route's body rule is json_shape", where)
			}
			p.TakesBody = true
		}
		if v, ok := rm["answers"]; ok {
			if route.Answers, err = parseAnswers(v, where+".answers", route.Body); err != nil {
				return err
			}
		}
		p.Routes[id] = route
	}
	return getBodyOverlap(p, ids)
}

// getBodyOverlap refuses a GET route with a body rule that could match a request a GET route without one also
// matches: the request's framing would depend on which of the two a grant names first.
func getBodyOverlap(p *Profile, ids []string) error {
	for _, a := range ids {
		for _, b := range ids {
			ra, rb := p.Routes[a], p.Routes[b]
			if ra.Rule.Method == "GET" && rb.Rule.Method == "GET" && ra.Body != nil && rb.Body == nil &&
				routesOverlap(ra.Rule, rb.Rule, p.PathCase) {
				return fail("route %s and route %s: a GET route with a body rule and one without overlap", a, b)
			}
		}
	}
	return nil
}

// routesOverlap reports whether some path matches both routes: as many segments, each pair equal under the
// case, or a star beside a segment a star admits, or two stars.
func routesOverlap(a, b rules.Rule, c rules.Case) bool {
	fa, fb := rules.Fold(a.Segments, c), rules.Fold(b.Segments, c)
	if len(fa) != len(fb) {
		return false
	}
	for i := range fa {
		switch x, y := fa[i], fb[i]; {
		case x == "*" && y == "*":
		case x == "*":
			if !rules.StarSegment(y) {
				return false
			}
		case y == "*":
			if !rules.StarSegment(x) {
				return false
			}
		case x != y:
			return false
		}
	}
	return true
}

// parseResponse reads a route's response rule: exactly json_project, a list of paths.
func parseResponse(v any, where string) (*projection.Spec, error) {
	m, err := fields(v, where, []string{"json_project"}, nil)
	if err != nil {
		return nil, err
	}
	paths, err := stringList(m["json_project"], where+".json_project")
	if err != nil {
		return nil, err
	}
	spec, err := projection.Parse(paths)
	if err != nil {
		return nil, fail("%s.json_project: %v", where, err)
	}
	return spec, nil
}

// parseBody reads a route's body rule: exactly one matcher, graphql_documents or json_shape, then max_bytes and
// retry.
func parseBody(v any, where string) (*Body, error) {
	m, err := fields(v, where, nil, []string{"graphql_documents", "json_shape", "max_bytes", "retry"})
	if err != nil {
		return nil, err
	}
	_, docs := m["graphql_documents"]
	_, shape := m["json_shape"]
	if docs == shape {
		return nil, fail("%s: want exactly one of graphql_documents and json_shape", where)
	}
	b := &Body{}
	if b.MaxBytes, err = optionalInteger(m, "max_bytes", where+".max_bytes", 1, body.MaxLength, body.MaxLength); err != nil {
		return nil, err
	}
	if r, ok := m["retry"]; ok {
		if b.Retry, ok = r.(bool); !ok {
			return nil, fail("%s.retry: want true or false", where)
		}
	}
	if shape {
		at := where + ".json_shape"
		if b.Matcher, err = matcher.ParseShape(m["json_shape"], b.MaxBytes, valuePattern); err != nil {
			return nil, fail("%s: %v", at, err)
		}
		return b, nil
	}
	at := where + ".graphql_documents"
	g, err := fields(m["graphql_documents"], at, []string{"documents"}, nil)
	if err != nil {
		return nil, err
	}
	docList, err := stringList(g["documents"], at+".documents")
	if err != nil {
		return nil, err
	}
	if b.Matcher, err = matcher.NewDocuments(docList, b.MaxBytes); err != nil {
		return nil, fail("%s: %v", at, err)
	}
	return b, nil
}

// parseAnswers reads a route's answers: 1 to MaxAnswers of {name, when: {json_shape}, reply}, on a route whose
// body rule is json_shape, each answered shape's shortest body within the route's limit.
func parseAnswers(v any, where string, b *Body) ([]*Answer, error) {
	shape := false
	if b != nil {
		_, shape = b.Matcher.(*matcher.Shape)
	}
	if !shape {
		return nil, fail("%s: want a route with a json_shape body rule", where)
	}
	l, err := list(v, where)
	if err != nil {
		return nil, err
	}
	if len(l) > MaxAnswers {
		return nil, fail("%s: want at most %d", where, MaxAnswers)
	}
	out := make([]*Answer, len(l))
	names := map[string]bool{}
	for i, raw := range l {
		at := fmt.Sprintf("%s[%d]", where, i)
		m, err := fields(raw, at, []string{"name", "when", "reply"}, nil)
		if err != nil {
			return nil, err
		}
		a := &Answer{}
		if a.Name, err = matching(m["name"], answerRE, at+".name"); err != nil {
			return nil, err
		}
		if names[a.Name] {
			return nil, fail("%s.name: %q is used twice", at, a.Name)
		}
		names[a.Name] = true
		w, err := fields(m["when"], at+".when", []string{"json_shape"}, nil)
		if err != nil {
			return nil, err
		}
		if a.Matcher, err = matcher.ParseShape(w["json_shape"], b.MaxBytes, valuePattern); err != nil {
			return nil, fail("%s.when.json_shape: %v", at, err)
		}
		if err := parseReply(m["reply"], at+".reply", a); err != nil {
			return nil, err
		}
		out[i] = a
	}
	return out, nil
}

// answerStatus holds the statuses an answer may reply: 200 to 203, and 4xx but the ones RFC 9110 gives a header
// an answer cannot carry: 401 WWW-Authenticate, 405 Allow, 407 Proxy-Authenticate and 426 Upgrade, which it
// requires, and 416 Content-Range, which it recommends. 204 takes no Content-Length, which every answer carries.
func answerStatus(s int) bool {
	switch {
	case s >= 200 && s <= 203:
		return true
	case s == 401 || s == 405 || s == 407 || s == 416 || s == 426:
		return false
	default:
		return s >= 400 && s <= 499
	}
}

// parseReply reads an answer's reply: status, content_type? and body, a body declared as json (application/json
// or a +json type) one strict JSON document.
func parseReply(v any, where string, a *Answer) error {
	m, err := fields(v, where, []string{"status", "body"}, []string{"content_type"})
	if err != nil {
		return err
	}
	if a.Status, err = integer(m["status"], where+".status", 200, 499); err != nil {
		return err
	}
	if !answerStatus(a.Status) {
		return fail("%s.status: %d is not one an answer can reply", where, a.Status)
	}
	if c, ok := m["content_type"]; ok {
		if a.ContentType, err = matching(c, mediaRE, where+".content_type"); err != nil {
			return err
		}
		if len(a.ContentType) > MaxAnswerMediaBytes {
			return fail("%s.content_type: want at most %d bytes", where, MaxAnswerMediaBytes)
		}
	}
	body, err := str(m["body"], where+".body")
	if err != nil {
		return err
	}
	if len(body) > MaxAnswerBody {
		return fail("%s.body: want at most %d bytes", where, MaxAnswerBody)
	}
	a.Body = []byte(body)
	media, _, _ := strings.Cut(a.ContentType, ";")
	media = strings.ToLower(strings.TrimRight(media, " \t"))
	if media == "application/json" || strings.HasSuffix(media, "+json") {
		if perr := projection.Check(a.Body); perr != nil {
			return fail("%s.body: the content type is json and the body is not: %s", where, perr.Reason)
		}
	}
	return nil
}

// parseQuery reads a route's declared parameters.
func parseQuery(v any, where string, p *Profile) (*query.Spec, error) {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return nil, fail("%s: want a non-empty object", where)
	}
	if len(m) > maxQueryParams {
		return nil, fail("%s: at most %d parameters", where, maxQueryParams)
	}
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	var params []query.Param
	for _, name := range names {
		if len(name) > maxQueryName || !credential.QueryName(name) {
			return nil, fail("%s: name %q off [A-Za-z0-9_.-]{1,64}", where, name)
		}
		at := where + "." + name
		if credentialName(p, name) {
			return nil, fail("%s: a credential's name, refused or read by a query form", at)
		}
		pm, err := fields(m[name], at, []string{"re", "required"}, nil)
		if err != nil {
			return nil, err
		}
		text, err := str(pm["re"], at+".re")
		if err != nil {
			return nil, err
		}
		re, err := valuePattern(text)
		if err != nil {
			return nil, fail("%s.re: %v", at, err)
		}
		required, ok := pm["required"].(bool)
		if !ok {
			return nil, fail("%s.required: want true or false", at)
		}
		params = append(params, query.Param{Name: name, Pattern: re, Required: required})
	}
	spec, err := query.NewSpec(params, p.QueryCase == rules.Insensitive)
	if err != nil {
		return nil, fail("%s: %v", where, err)
	}
	return spec, nil
}

// credentialName reports whether name is, without ASCII case, a refused query name or the parameter of the
// inbound or outbound query form.
func credentialName(p *Profile, name string) bool {
	if _, refused := p.Refuse.Form(func(string) bool { return false }, []string{name}); refused {
		return true
	}
	return p.Inbound.Form == credential.FormQuery && strings.EqualFold(name, p.Inbound.Param) ||
		p.Outbound.Form == OutQuery && strings.EqualFold(name, p.Outbound.Param)
}

// valuePattern compiles a declared parameter's pattern, bounded in length and in expanded size.
func valuePattern(text string) (*regexp.Regexp, error) {
	if text == "" || len(text) > maxPatternBytes {
		return nil, fmt.Errorf("want 1 to %d bytes", maxPatternBytes)
	}
	tree, err := syntax.Parse(text, syntax.Perl)
	if err != nil {
		return nil, errors.New("not a valid regular expression")
	}
	if expanded(tree, maxPatternNodes) > maxPatternNodes {
		return nil, fmt.Errorf("over %d nodes with its repetitions written out", maxPatternNodes)
	}
	re, err := fullmatch(text)
	if err != nil {
		return nil, errors.New("not a valid regular expression")
	}
	return re, nil
}

// expanded is the size of a parsed pattern with its repetitions written out: a literal counts its runes, any
// other node one plus its operands, and a repetition its operand times its upper bound (its lower bound plus
// one when unbounded). Counting stops past limit, so no product overflows.
func expanded(re *syntax.Regexp, limit int) int {
	switch re.Op {
	case syntax.OpLiteral:
		return min(len(re.Rune), limit+1)
	case syntax.OpRepeat:
		count := re.Max
		if count < 0 {
			count = re.Min + 1
		}
		return min(max(count, 1)*expanded(re.Sub[0], limit), limit+1)
	}
	n := 1
	for _, s := range re.Sub {
		if n += expanded(s, limit); n > limit {
			return limit + 1
		}
	}
	return n
}
