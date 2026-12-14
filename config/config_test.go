package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/matcher"
	"github.com/jamesearl/sigillite/projection"
	"github.com/jamesearl/sigillite/rules"
)

const (
	profilePath = "/etc/sigillite/profiles/example.json"
	keyPath     = "/run/secrets/sigillite/upstream.key"
	upstreamKey = "ThrowawayUpstreamKey0123456789ab"
)

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

var (
	keyA = sha("sigillite throwaway key a")
	keyB = sha("sigillite throwaway key b")
	keyC = sha("sigillite throwaway key c")
)

var expires = time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)

func baseProfile() map[string]any {
	return map[string]any{
		"name":        "example-1",
		"path_case":   "insensitive",
		"key_pattern": "[A-Za-z0-9]{16,128}",
		"inbound":     map[string]any{"form": "scheme_params", "header": "Authorization", "scheme": "Example", "param": "Token"},
		"refuse": map[string]any{"headers": []any{"X-Example-Token", "X-Legacy-Token", "X-Example-Authorization"},
			"query": []any{"AccessKey", "access_key"}},
		"outbound": map[string]any{"form": "header", "header": "Authorization",
			"template": `Example Client="sigillite", Device="{consumer}", DeviceId="sigillite-{consumer}", Version="1", Token="{key}"`},
		"deny": []any{"GET /Auth/**", "GET /Devices/**", "GET /Sessions/*/**", "GET /System/Configuration/**",
			"GET /System/Info/**", "GET /System/Logs/**", "GET /Users/**"},
		"routes": map[string]any{
			"sessions": map[string]any{"method": "GET", "path": "/Sessions"},
			"ping":     map[string]any{"method": "GET", "path": "/System/Ping"},
			"similar":  map[string]any{"method": "GET", "path": "/Items/*/Similar"},
		},
	}
}

func grant(consumer string, routes ...string) map[string]any {
	rs := make([]any, len(routes))
	for i, r := range routes {
		rs[i] = r
	}
	return map[string]any{"consumer": consumer, "digest_file": "/run/secrets/sigillite/" + consumer + ".sha256", "routes": rs}
}

func baseInstance() map[string]any {
	return map[string]any{
		"listen_host": "0.0.0.0",
		"expires":     "2031-01-01T00:00:00Z",
		"profiles":    map[string]any{"example": profilePath},
		"upstreams": []any{map[string]any{
			"id": "upstream-a", "profile": "example", "listen_port": 8096,
			"target":   map[string]any{"host": "upstream.example.test", "port": 8096},
			"key_file": keyPath,
			"grants":   []any{grant("consumer", "sessions", "ping")},
		}},
	}
}

type fixture struct {
	cfg     map[string]any
	profile map[string]any
	files   map[string][]byte
	keys    map[string]string
}

func newFixture() *fixture {
	return &fixture{cfg: baseInstance(), profile: baseProfile(), files: map[string][]byte{keyPath: []byte(upstreamKey + "\n")},
		keys: map[string]string{"consumer": keyA}}
}

func (f *fixture) upstream(i int) map[string]any {
	return f.cfg["upstreams"].([]any)[i].(map[string]any)
}

func (f *fixture) grant(i int) map[string]any {
	return f.upstream(0)["grants"].([]any)[i].(map[string]any)
}

func (f *fixture) setGrants(gs ...map[string]any) {
	list := make([]any, len(gs))
	for i, g := range gs {
		list[i] = g
	}
	f.upstream(0)["grants"] = list
}

func (f *fixture) reader() Reader {
	files := map[string][]byte{}
	for k, v := range f.files {
		files[k] = v
	}
	if _, ok := files[profilePath]; !ok && f.profile != nil {
		data, err := json.Marshal(f.profile)
		if err != nil {
			panic(err)
		}
		files[profilePath] = data
	}
	ups, _ := f.cfg["upstreams"].([]any)
	for _, u := range ups {
		um, ok := u.(map[string]any)
		if !ok {
			continue
		}
		gs, ok := um["grants"].([]any)
		if !ok {
			continue
		}
		for _, g := range gs {
			gm, ok := g.(map[string]any)
			if !ok {
				continue
			}
			path, _ := gm["digest_file"].(string)
			consumer, _ := gm["consumer"].(string)
			if _, set := files[path]; !set && path != "" {
				k, ok := f.keys[consumer]
				if !ok {
					k = keyC
				}
				files[path] = []byte(sha(k) + "\n")
			}
		}
	}
	return func(path string) ([]byte, error) {
		data, ok := files[path]
		if !ok {
			return nil, fs.ErrNotExist
		}
		return data, nil
	}
}

func (f *fixture) load() (*Instance, error) {
	data, err := json.Marshal(f.cfg)
	if err != nil {
		panic(err)
	}
	return Parse(data, f.reader())
}

func mustLoad(t *testing.T, f *fixture) *Instance {
	t.Helper()
	inst, err := f.load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return inst
}

func assertRejected(t *testing.T, f *fixture, what any) {
	t.Helper()
	if _, err := f.load(); err == nil {
		t.Errorf("accepted: %v", what)
	} else {
		var ce *Error
		if !errors.As(err, &ce) {
			t.Errorf("%v: error of type %T", what, err)
		}
	}
}

func TestBaseLoads(t *testing.T) {
	inst := mustLoad(t, newFixture())
	if inst.ListenHost != "0.0.0.0" || inst.MaxConnections != 16 || !inst.Expires.Equal(expires) {
		t.Errorf("%+v", inst)
	}
	u := inst.Upstreams[0]
	if u.ID != "upstream-a" || u.ListenPort != 8096 || u.Host != "upstream.example.test" || u.Port != 8096 ||
		u.HostHeader != "upstream.example.test:8096" || u.Key != upstreamKey || u.InFlight != 8 || u.Timeout != 5*time.Second {
		t.Errorf("%+v", u)
	}
	if len(u.Grants) != 1 || u.Grants[0].Consumer != "consumer" || u.Grants[0].Keys[0].Digest != sha(keyA) {
		t.Errorf("%+v", u.Grants)
	}
	var texts []string
	for _, r := range u.Grants[0].Routes {
		texts = append(texts, r.Rule.Text)
	}
	if strings.Join(texts, ",") != "GET /Sessions,GET /System/Ping" {
		t.Errorf("%q", texts)
	}
	p := u.Profile
	if p.Name != "example-1" || len(p.Deny) != 7 || p.Deny[0].Text != "GET /Auth/**" || p.Inbound.Scheme != "Example" {
		t.Errorf("%+v", p)
	}
	if got := p.Outbound.Template.Render("c", "K"); got != `Example Client="sigillite", Device="c", DeviceId="sigillite-c", Version="1", Token="K"` {
		t.Errorf("%q", got)
	}
}

func TestRouteMethods(t *testing.T) {
	for _, m := range []any{"POST", "HEAD", "get", 5, nil} {
		f := newFixture()
		f.profile["routes"].(map[string]any)["sessions"].(map[string]any)["method"] = m
		assertRejected(t, f, m)
	}
	for _, m := range []string{"PUT", "PATCH", "DELETE", "HEAD"} {
		f := bodyFixture(documents("{}"))
		f.profile["routes"].(map[string]any)["counts"].(map[string]any)["method"] = m
		assertRejected(t, f, m+" with a body rule")
	}
}

func TestRoutePaths(t *testing.T) {
	for _, c := range []any{"/Sessions/**", "/a.b", "", 5, nil} {
		f := newFixture()
		f.profile["routes"].(map[string]any)["sessions"].(map[string]any)["path"] = c
		assertRejected(t, f, c)
	}
}

func TestRoutesCoveredByDeny(t *testing.T) {
	for _, path := range []string{"/Auth/Keys", "/auth/keys", "/*/Keys", "/Sessions/*", "/Users/*/Images/Primary"} {
		f := newFixture()
		f.profile["routes"].(map[string]any)["extra"] = map[string]any{"method": "GET", "path": path}
		assertRejected(t, f, path)
	}
	f := newFixture()
	f.profile["deny"] = []any{"GET /**"}
	assertRejected(t, f, "GET /**")
}

func TestRoutesShape(t *testing.T) {
	for _, c := range []any{map[string]any{}, []any{}, "x", nil, []any{map[string]any{"method": "GET", "path": "/a"}}} {
		f := newFixture()
		f.profile["routes"] = c
		assertRejected(t, f, c)
	}
	f := newFixture()
	f.profile["routes"] = map[string]any{"only": map[string]any{"method": "GET", "path": "/x"}}
	f.setGrants(grant("consumer", "only"))
	mustLoad(t, f)
}

func TestRouteIDsAndFields(t *testing.T) {
	for _, id := range []string{"Sessions", "a b", "", strings.Repeat("x", 33), "a_b", "a.b"} {
		f := newFixture()
		f.profile["routes"].(map[string]any)[id] = map[string]any{"method": "GET", "path": "/Other"}
		assertRejected(t, f, id)
	}
	for _, extra := range []string{"max_body", "Method"} {
		f := newFixture()
		f.profile["routes"].(map[string]any)["ping"].(map[string]any)[extra] = map[string]any{}
		assertRejected(t, f, extra)
	}
	for _, missing := range []string{"method", "path"} {
		f := newFixture()
		delete(f.profile["routes"].(map[string]any)["ping"].(map[string]any), missing)
		assertRejected(t, f, missing)
	}
	f := newFixture()
	f.profile["routes"].(map[string]any)["ping"] = "GET /System/Ping"
	assertRejected(t, f, "route as a string")
	f = newFixture()
	f.profile["routes"].(map[string]any)[strings.Repeat("r", 32)] = map[string]any{"method": "GET", "path": "/Other"}
	mustLoad(t, f)
}

func TestDenyRules(t *testing.T) {
	for _, c := range []any{"GET /a/**/b", 7, nil} {
		f := newFixture()
		f.profile["deny"] = append(f.profile["deny"].([]any), c)
		assertRejected(t, f, c)
	}
	for _, c := range []any{[]any{}, "GET /Auth/**", nil, map[string]any{}} {
		f := newFixture()
		f.profile["deny"] = c
		assertRejected(t, f, c)
	}
}

func TestGrantShape(t *testing.T) {
	for _, c := range []any{nil, map[string]any{}, "consumer", []any{"consumer"}, []any{nil}} {
		f := newFixture()
		f.upstream(0)["grants"] = c
		assertRejected(t, f, c)
	}
	for _, c := range []any{[]any{}, nil, "sessions", []any{"sessions", "sessions"}, []any{"nope"}, []any{5}, []any{"Sessions"}} {
		f := newFixture()
		f.grant(0)["routes"] = c
		assertRejected(t, f, c)
	}
}

func TestDuplicateConsumer(t *testing.T) {
	f := newFixture()
	a := grant("alpha", "sessions")
	b := grant("alpha", "ping")
	b["digest_file"] = "/run/secrets/sigillite/alpha2.sha256"
	f.setGrants(a, b)
	f.files["/run/secrets/sigillite/alpha2.sha256"] = []byte(sha(keyB))
	assertRejected(t, f, "duplicate consumer")
}

func TestDigestFileContents(t *testing.T) {
	good := sha(keyA)
	for _, c := range []string{good[:63], good + "0", strings.ToUpper(good), "g" + good[1:], good + "\n\n", " " + good,
		good + " ", good + "\r\n", "", "\n", good[:63] + "\u00e9", "\ufeff" + good, strings.Repeat("\xff", 64)} {
		f := newFixture()
		f.files["/run/secrets/sigillite/consumer.sha256"] = []byte(c)
		assertRejected(t, f, c)
	}
	for _, c := range []string{good, good + "\n"} {
		f := newFixture()
		f.files["/run/secrets/sigillite/consumer.sha256"] = []byte(c)
		if got := mustLoad(t, f).Upstreams[0].Grants[0].Keys[0].Digest; got != good {
			t.Errorf("%q: %q", c, got)
		}
	}
}

func TestDigestReuse(t *testing.T) {
	one, two := map[string]any{"n": 1, "digest_file": digestOne}, map[string]any{"n": 2, "digest_file": digestTwo}
	retired := map[string]any{"n": 1, "digest_file": digestOne, "retired": true}
	second := func(f *fixture, key string) {
		f.cfg["upstreams"] = append(f.cfg["upstreams"].([]any), map[string]any{"id": "upstream-b", "profile": "example", "listen_port": 8097,
			"target": map[string]any{"host": "other.example.test", "port": 80}, "key_file": keyPath,
			"grants": []any{map[string]any{"consumer": "consumer", "routes": []any{"ping"},
				"digest_file": "/run/secrets/sigillite/consumer.b.sha256"}}})
		f.files["/run/secrets/sigillite/consumer.b.sha256"] = []byte(sha(key))
	}
	other := func(f *fixture, key string) {
		f.upstream(0)["grants"] = append(f.upstream(0)["grants"].([]any), grant("other", "ping"))
		f.keys["other"] = key
	}
	for name, edit := range map[string]func(f *fixture){
		"one grant, one file without its newline": func(f *fixture) {
			rotating(f, one, two)
			f.files[digestTwo] = []byte(sha(keyA))
		},
		"one grant, the copy retired": func(f *fixture) {
			rotating(f, one, map[string]any{"n": 2, "digest_file": digestTwo, "retired": true})
			f.files[digestTwo] = []byte(sha(keyA))
		},
		"two grants":                              func(f *fixture) { other(f, keyA) },
		"two upstreams, one consumer":             func(f *fixture) { second(f, keyA) },
		"a retired key's digest in another grant": func(f *fixture) { rotating(f, retired, two); other(f, keyA) },
		"a second key's digest in another grant":  func(f *fixture) { rotating(f, one, two); other(f, keyB) },
	} {
		f := newFixture()
		edit(f)
		assertRejected(t, f, name)
	}
	f := newFixture()
	rotating(f, retired, two)
	other(f, keyC)
	second(f, "sigillite throwaway key d")
	inst := mustLoad(t, f)
	if len(inst.Upstreams) != 2 || inst.Upstreams[1].ID != "upstream-b" || inst.Upstreams[1].Grants[0].Keys[0].Label != "consumer/upstream-b#1" {
		t.Errorf("%+v", inst.Upstreams)
	}
}

func TestUpstreamIDsAndPorts(t *testing.T) {
	for key, taken := range map[string]any{"id": "upstream-a", "listen_port": 8096} {
		f := connFixture(2)
		f.upstream(1)[key] = taken
		assertRejected(t, f, "duplicate "+key)
	}
	for _, c := range []any{[]any{}, nil, map[string]any{}, "x"} {
		f := newFixture()
		f.cfg["upstreams"] = c
		assertRejected(t, f, c)
	}
}

func TestExpiry(t *testing.T) {
	for _, c := range []any{"2031-01-01T00:00:00", "2031-01-01T00:00:00+00:00", "2031-01-01T00:00:00+02:00", "2031-01-01",
		"tomorrow", "2027-02-30T00:00:00Z", "2031-01-01T24:00:00Z", "", "2031-01-01T00:00:00z", "2031-01-01 00:00:00Z",
		"2031-01-01T00:00:00.1234567Z", "\u0662031-01-01T00:00:00Z", "2031-01-01T00:00:00Z\n", "2027-02-29T00:00:00Z",
		"2031-01-01T23:59:60Z", "2027-13-01T00:00:00Z", "2031-01-01T00:60:00Z", "2031-01-01T00:00:00.Z", 1893456000, nil} {
		f := newFixture()
		f.cfg["expires"] = c
		assertRejected(t, f, c)
	}
}

func TestExpiryLimits(t *testing.T) {
	for c, want := range map[string]time.Time{
		"2031-01-01T00:00:00.000001Z": time.Date(2031, 1, 1, 0, 0, 0, 1000, time.UTC),
		"2028-02-29T00:00:00Z":        time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC),
		"2031-01-01T23:59:59.5Z":      time.Date(2031, 1, 1, 23, 59, 59, 5e8, time.UTC),
		"2020-01-01T00:00:00Z":        time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
	} {
		f := newFixture()
		f.cfg["expires"] = c
		if got := mustLoad(t, f).Expires; !got.Equal(want) {
			t.Errorf("%s: %v", c, got)
		}
	}
}

func TestUnknownKeys(t *testing.T) {
	edits := map[string]func(f *fixture){
		"top":       func(f *fixture) { f.cfg["denylist"] = []any{} },
		"case twin": func(f *fixture) { f.cfg["Expires"] = f.cfg["expires"]; delete(f.cfg, "expires") },
		"upstream":  func(f *fixture) { f.upstream(0)["tls"] = true },
		"target":    func(f *fixture) { f.upstream(0)["target"].(map[string]any)["scheme"] = "http" },
		"grant":     func(f *fixture) { f.grant(0)["expires"] = "2031-01-01T00:00:00Z" },
		"profile":   func(f *fixture) { f.profile["denylist"] = []any{} },
		"inbound":   func(f *fixture) { f.profile["inbound"].(map[string]any)["query"] = "x" },
		"refuse":    func(f *fixture) { f.profile["refuse"].(map[string]any)["cookies"] = []any{} },
		"outbound":  func(f *fixture) { f.profile["outbound"].(map[string]any)["param"] = "x" },
	}
	for name, edit := range edits {
		f := newFixture()
		edit(f)
		assertRejected(t, f, name)
	}
}

func TestMissingKeys(t *testing.T) {
	top := []string{"listen_host", "expires", "profiles", "upstreams"}
	for _, k := range top {
		f := newFixture()
		delete(f.cfg, k)
		assertRejected(t, f, k)
	}
	for _, k := range []string{"id", "profile", "listen_port", "target", "key_file", "grants"} {
		f := newFixture()
		delete(f.upstream(0), k)
		assertRejected(t, f, k)
	}
	for _, k := range []string{"host", "port"} {
		f := newFixture()
		delete(f.upstream(0)["target"].(map[string]any), k)
		assertRejected(t, f, k)
	}
	for _, k := range []string{"consumer", "digest_file", "routes"} {
		f := newFixture()
		delete(f.grant(0), k)
		assertRejected(t, f, k)
	}
	for _, k := range []string{"name", "path_case", "key_pattern", "inbound", "refuse", "outbound", "deny", "routes"} {
		f := newFixture()
		delete(f.profile, k)
		assertRejected(t, f, k)
	}
	for _, k := range []string{"form", "header", "scheme", "param"} {
		f := newFixture()
		delete(f.profile["inbound"].(map[string]any), k)
		assertRejected(t, f, k)
	}
	for _, k := range []string{"headers", "query"} {
		f := newFixture()
		delete(f.profile["refuse"].(map[string]any), k)
		assertRejected(t, f, k)
	}
	for _, k := range []string{"form", "header", "template"} {
		f := newFixture()
		delete(f.profile["outbound"].(map[string]any), k)
		assertRejected(t, f, k)
	}
}

func TestTopLevelType(t *testing.T) {
	r := newFixture().reader()
	for _, c := range []string{"[]", `"x"`, "null", "3", "true"} {
		if _, err := Parse([]byte(c), r); err == nil {
			t.Errorf("%s accepted", c)
		}
	}
}

func TestTargetHost(t *testing.T) {
	for _, c := range []any{"", "upstream/x", "-bad", "Upstream", "upstream:8096", "up stream", "bad-.x", "a..b", nil} {
		f := newFixture()
		f.upstream(0)["target"].(map[string]any)["host"] = c
		assertRejected(t, f, c)
	}
}

func TestPortLiteral(t *testing.T) {
	f := newFixture()
	data, _ := json.Marshal(f.cfg)
	for _, field := range []string{`"listen_port":`, `"port":`} {
		for _, lit := range []string{"true", "0", "65536", `"8096"`, "8096.5", "-1", "8096.0", "8.096e3", "08096", "-0", "8096e0"} {
			text := strings.Replace(string(data), field+"8096", field+lit, 1)
			if text == string(data) {
				t.Fatal("fixture shape changed")
			}
			if _, err := Parse([]byte(text), f.reader()); err == nil {
				t.Errorf("%s%s accepted", field, lit)
			}
		}
		for _, lit := range []string{"1", "65535"} {
			if _, err := Parse([]byte(strings.Replace(string(data), field+"8096", field+lit, 1)), f.reader()); err != nil {
				t.Errorf("%s%s: %v", field, lit, err)
			}
		}
	}
}

func TestListenHost(t *testing.T) {
	for _, c := range []any{"localhost", "::", "0.0.0.0.0", "", nil, "127.000.0.1", 2130706433, " 0.0.0.0", "256.0.0.1", "01.2.3.4"} {
		f := newFixture()
		f.cfg["listen_host"] = c
		assertRejected(t, f, c)
	}
	mustLoad(t, func() *fixture { f := newFixture(); f.cfg["listen_host"] = "127.0.0.1"; return f }())
}

func TestLimits(t *testing.T) {
	top := func(f *fixture) map[string]any { return f.cfg }
	up := func(f *fixture) map[string]any { return f.upstream(0) }
	for _, c := range []struct {
		where func(f *fixture) map[string]any
		key   string
		value any
	}{
		{top, "max_connections", 0}, {top, "max_connections", 4097}, {top, "max_connections", "16"},
		{up, "max_connections", 0}, {up, "max_connections", "8"}, {up, "max_connections", nil},
		{up, "in_flight", 0}, {up, "in_flight", 1025}, {up, "in_flight", nil},
		{up, "timeout_s", 0}, {up, "timeout_s", -1}, {up, "timeout_s", "5"}, {up, "timeout_s", 0.0009}, {up, "timeout_s", 300.000000001},
	} {
		f := newFixture()
		c.where(f)[c.key] = c.value
		assertRejected(t, f, fmt.Sprintf("%s %v", c.key, c.value))
	}
	for _, n := range []int{1, 1024} {
		f := newFixture()
		f.upstream(0)["in_flight"] = n
		if got := mustLoad(t, f).Upstreams[0].InFlight; got != n {
			t.Errorf("in_flight %d: %d", n, got)
		}
	}
	for s, want := range map[float64]time.Duration{300: 300 * time.Second, 0.001: time.Millisecond, 299.999999999: 299999999999} {
		f := newFixture()
		f.upstream(0)["timeout_s"] = s
		if got := mustLoad(t, f).Upstreams[0].Timeout; got != want {
			t.Errorf("timeout_s %v: %v", s, got)
		}
	}
}

func TestHostHeader(t *testing.T) {
	for _, c := range []any{"a\r\nb", "Upstream:80", "a:", ":80", 5, nil, "a:b", "a:0", "a:65536", "a:08"} {
		f := newFixture()
		f.upstream(0)["host_header"] = c
		assertRejected(t, f, c)
	}
	for _, c := range []string{"a", "a.b:1", "192.0.2.1:65535", "upstream.example.test"} {
		f := newFixture()
		f.upstream(0)["host_header"] = c
		if got := mustLoad(t, f).Upstreams[0].HostHeader; got != c {
			t.Errorf("%q", got)
		}
	}
}

func TestFilePaths(t *testing.T) {
	const relative = "secrets/file"
	profile, _ := json.Marshal(baseProfile())
	for name, c := range map[string]struct {
		content string
		edit    func(f *fixture, path any)
	}{
		"key_file":          {upstreamKey, func(f *fixture, path any) { f.upstream(0)["key_file"] = path }},
		"previous_key_file": {previousKey, func(f *fixture, path any) { f.upstream(0)["previous_key_file"] = path }},
		"digest_file":       {sha(keyA), func(f *fixture, path any) { f.grant(0)["digest_file"] = path }},
		"profiles":          {string(profile), func(f *fixture, path any) { f.cfg["profiles"] = map[string]any{"example": path} }},
	} {
		for _, path := range []any{relative, 5} {
			f := newFixture()
			f.files[relative] = []byte(c.content)
			c.edit(f, path)
			assertRejected(t, f, fmt.Sprintf("%s %v", name, path))
		}
	}
}

func TestUpstreamKeyFile(t *testing.T) {
	const narrow, wide = "[A-Za-z0-9]{16,128}", "(?s).+"
	a := strings.Repeat("a", 4097)
	for _, c := range []struct {
		pattern, content, want string
	}{
		{narrow, a[:16], a[:16]}, {narrow, a[:128], a[:128]}, {narrow, a[:129], ""}, {narrow, "", ""}, {narrow, "\n", ""},
		{narrow, "Throwaway_UpstreamKey0123456789", ""}, {narrow, upstreamKey + "\n\n", ""}, {narrow, upstreamKey + "\r\n", ""},
		{wide, a[:15], ""}, {wide, a[:16], a[:16]}, {wide, a[:4096], a[:4096]}, {wide, a[:4096] + "\n", a[:4096]},
		{wide, a, ""}, {wide, a + "\n", ""},
		{wide, `Throwaway"UpstreamKey0123456789`, ""}, {wide, "Throwaway UpstreamKey0123456789", ""},
		{wide, `Throwaway\UpstreamKey0123456789`, ""}, {wide, "Throwaway\rUpstreamKey0123456789", ""},
		{wide, "ThrowawayUpstreamKey01234567\x01", ""}, {wide, "Throwaway\nUpstreamKey0123456789", ""},
		{wide, "ThrowawayUpstreamKey0123456\u00e9", ""}, {wide, a[:15] + "!", a[:15] + "!"}, {wide, a[:15] + "~", a[:15] + "~"},
		{wide, a[:15] + "\x7f", ""},
	} {
		f := newFixture()
		f.profile["key_pattern"] = c.pattern
		f.files[keyPath] = []byte(c.content)
		if inst, err := f.load(); (err == nil) != (c.want != "") || err == nil && inst.Upstreams[0].Key != c.want {
			t.Errorf("%s, %d bytes %.40q: %v", c.pattern, len(c.content), c.content, err)
		}
	}
}

func TestReadFileSize(t *testing.T) {
	dir := t.TempDir()
	at := filepath.Join(dir, "at")
	over := filepath.Join(dir, "over")
	os.WriteFile(at, []byte(strings.Repeat("x", maxFileBytes)), 0o600)
	os.WriteFile(over, []byte(strings.Repeat("x", maxFileBytes+1)), 0o600)
	if data, err := ReadFile(at); err != nil || len(data) != maxFileBytes {
		t.Errorf("1 MiB: %d %v", len(data), err)
	}
	if _, err := ReadFile(over); err == nil {
		t.Error("1 MiB + 1 read")
	}
}

func TestInstanceProfileNames(t *testing.T) {
	for _, name := range []string{"Example", "", strings.Repeat("x", 33)} {
		f := newFixture()
		f.cfg["profiles"] = map[string]any{name: profilePath}
		f.upstream(0)["profile"] = name
		assertRejected(t, f, name)
	}
	f := newFixture()
	f.cfg["profiles"] = map[string]any{}
	assertRejected(t, f, "no profiles")
	f = newFixture()
	f.cfg["profiles"] = []any{profilePath}
	assertRejected(t, f, "profiles as a list")
}

func TestUpstreamProfileReference(t *testing.T) {
	for _, ref := range []any{nil, 5, "absent", "Example", ""} {
		f := newFixture()
		f.upstream(0)["profile"] = ref
		assertRejected(t, f, ref)
	}
}

func TestUnusedProfile(t *testing.T) {
	f := newFixture()
	f.cfg["profiles"] = map[string]any{"example": profilePath, "spare": "/etc/sigillite/profiles/spare.json"}
	f.files["/etc/sigillite/profiles/spare.json"] = []byte(`{"name": "spare"}`)
	assertRejected(t, f, "a broken unused profile")
	data, _ := json.Marshal(baseProfile())
	f.files["/etc/sigillite/profiles/spare.json"] = data
	if inst := mustLoad(t, f); inst.Upstreams[0].Profile.Name != "example-1" {
		t.Errorf("%+v", inst.Upstreams[0].Profile)
	}
}

func TestHostnameLength(t *testing.T) {
	label := strings.Repeat("a", 63)
	at := label + "." + label + "." + label + "." + strings.Repeat("a", 61)
	if len(at) != 253 {
		t.Fatal(len(at))
	}
	f := newFixture()
	f.upstream(0)["target"].(map[string]any)["host"] = at
	if got := mustLoad(t, f).Upstreams[0].HostHeader; got != at+":8096" {
		t.Errorf("%q", got)
	}
	f.upstream(0)["target"].(map[string]any)["host"] = at + "a"
	assertRejected(t, f, "254 bytes")
}

// a pattern is matched whole: one whose parentheses would close the gateway's anchor group early is invalid on
// its own and is refused
func TestKeyPatternAnchors(t *testing.T) {
	for _, pattern := range []string{"[a-z]{16,128})|(.*", "[a-z]{16,128})|(?s:.*", "x)|(", "[A-Za-z0-9]{16,128})(.*", `\Q[A-Za-z0-9]`, `[A-Za-z0-9]{16,128}\`} {
		f := newFixture()
		f.profile["key_pattern"] = pattern
		assertRejected(t, f, pattern)
	}
	f := newFixture()
	f.profile["key_pattern"] = "[a-z]{16,128}|[A-Za-z0-9]{32}"
	mustLoad(t, f)
	f.profile["key_pattern"] = "(?:[a-z]{16,128})|(?:x)"
	assertRejected(t, f, "an alternative the key matches neither side of")
}

func TestErrorsOmitFileContents(t *testing.T) {
	f := newFixture()
	f.files[keyPath] = []byte("Throwaway UpstreamKey0123456789")
	_, err := f.load()
	if err == nil || strings.Contains(err.Error(), "UpstreamKey") {
		t.Errorf("%v", err)
	}
	f = newFixture()
	f.files["/run/secrets/sigillite/consumer.sha256"] = []byte(strings.ToUpper(sha(keyA)))
	_, err = f.load()
	if err == nil || strings.Contains(strings.ToLower(err.Error()), sha(keyA)[:16]) {
		t.Errorf("%v", err)
	}
	f = newFixture()
	f.profile["key_pattern"] = "[a-z]{16,128}"
	_, err = f.load()
	if err == nil || strings.Contains(err.Error(), "Throwaway") {
		t.Errorf("%v", err)
	}
}

func TestProfileFields(t *testing.T) {
	cases := []struct {
		edit func(p map[string]any)
		what string
	}{
		{func(p map[string]any) { p["name"] = "" }, "empty name"},
		{func(p map[string]any) { p["name"] = "Example" }, "upper name"},
		{func(p map[string]any) { p["name"] = "a b" }, "spaced name"},
		{func(p map[string]any) { p["name"] = strings.Repeat("a", 65) }, "long name"},
		{func(p map[string]any) { p["name"] = 1 }, "numeric name"},
		{func(p map[string]any) { p["path_case"] = "Insensitive" }, "path case"},
		{func(p map[string]any) { p["path_case"] = "" }, "empty path case"},
		{func(p map[string]any) { p["path_case"] = true }, "bool path case"},
		{func(p map[string]any) { p["key_pattern"] = "" }, "empty regexp"},
		{func(p map[string]any) { p["key_pattern"] = 5 }, "numeric regexp"},
		{func(p map[string]any) { p["inbound"].(map[string]any)["header"] = "Author ization" }, "header name"},
		{func(p map[string]any) { p["inbound"].(map[string]any)["scheme"] = "Exam ple" }, "scheme"},
		{func(p map[string]any) { p["inbound"].(map[string]any)["param"] = "To-ken" }, "param"},
		{func(p map[string]any) { p["inbound"].(map[string]any)["param"] = "" }, "empty param"},
		{func(p map[string]any) { p["refuse"].(map[string]any)["headers"] = []any{"X A"} }, "header grammar"},
		{func(p map[string]any) { p["refuse"].(map[string]any)["headers"] = "X-A" }, "headers string"},
		{func(p map[string]any) { p["refuse"].(map[string]any)["query"] = []any{"k", "K"} }, "dup query"},
		{func(p map[string]any) { p["refuse"].(map[string]any)["query"] = []any{5} }, "query type"},
		{func(p map[string]any) { p["outbound"].(map[string]any)["header"] = "X A" }, "outbound header"},
	}
	for _, c := range cases {
		f := newFixture()
		c.edit(f.profile)
		assertRejected(t, f, c.what)
	}
	f := newFixture()
	f.profile["refuse"] = map[string]any{"headers": []any{}, "query": []any{}}
	f.profile["path_case"] = "sensitive"
	if name, ok := mustLoad(t, f).Upstreams[0].Profile.Refuse.Form(func(string) bool { return true }, nil); ok {
		t.Errorf("%s refused", name)
	}
}

func TestProfileFileFaults(t *testing.T) {
	for _, data := range []string{"{", "[]"} {
		f := newFixture()
		f.files[profilePath] = []byte(data)
		assertRejected(t, f, data)
	}
	f := newFixture()
	f.profile = nil
	assertRejected(t, f, "missing profile file")
}

func TestStrictJSON(t *testing.T) {
	for _, text := range []string{"", "{", `{"a": [}`, "\ufeff{}", "NaN", "{} x", "{}{}", `{"a":1,"a":2}`, `{"a":{"b":1,"b":1}}`,
		"{\"a\":\"\xff\"}", `{"a":Infinity}`, `{"a":01}`, strings.Repeat("[", maxDepth+2) + strings.Repeat("]", maxDepth+2),
		"\x00{}"} {
		if _, err := decodeStrict([]byte(text)); err == nil {
			t.Errorf("%q accepted", text)
		}
	}
	for _, text := range []string{"{}", " {\"a\": [1, 2.5, \"x\", null, true]} \n", "{\"a\":\"\\u00e9\"}",
		strings.Repeat("[", maxDepth+1) + strings.Repeat("]", maxDepth+1)} {
		if _, err := decodeStrict([]byte(text)); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	f := newFixture()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	prof, _ := json.Marshal(f.profile)
	f.cfg["profiles"] = map[string]any{"example": write("profile.json", prof)}
	f.upstream(0)["key_file"] = write("upstream.key", []byte(upstreamKey))
	f.grant(0)["digest_file"] = write("consumer.sha256", []byte(sha(keyA)))
	data, _ := json.Marshal(f.cfg)
	path := write("config.json", data)
	inst, err := Load(path, ReadFile)
	if err != nil || inst.Upstreams[0].Key != upstreamKey {
		t.Fatalf("%v", err)
	}
	if _, err := Load(filepath.Join(dir, "absent.json"), ReadFile); err == nil {
		t.Error("missing config accepted")
	}
	os.Remove(filepath.Join(dir, "consumer.sha256"))
	if _, err := Load(path, ReadFile); err == nil || !strings.Contains(err.Error(), "retired") || strings.Contains(err.Error(), dir) {
		t.Errorf("deleted digest file: %v", err)
	}
}

func TestDuplicateKeyInFile(t *testing.T) {
	f := newFixture()
	data, _ := json.Marshal(f.cfg)
	text := string(data[:len(data)-1]) + `,"expires":"2030-01-01T00:00:00Z"}`
	if _, err := Parse([]byte(text), f.reader()); err == nil {
		t.Error("repeated key accepted")
	}
}

func TestExpiredAtExpiry(t *testing.T) {
	inst := mustLoad(t, newFixture())
	if inst.Expired(expires.Add(-time.Microsecond)) || !inst.Expired(expires) || !inst.Expired(expires.Add(time.Hour)) {
		t.Error("boundary")
	}
}

func FuzzDecodeStrict(f *testing.F) {
	for _, s := range []string{"{}", `{"a":[1,{"b":null}]}`, `{"a":1,"a":2}`, "\ufeff{}", `[1e400]`, `"\u0000"`, `["\ud800"]`,
		`{"\ud83d\ude00":"\\\udc00"}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, err := decodeStrict(data)
		if err != nil {
			return
		}
		var std any
		dec := json.NewDecoder(strings.NewReader(string(data)))
		dec.UseNumber()
		if dec.Decode(&std) != nil {
			t.Fatalf("strict accepted what encoding/json refuses: %q", data)
		}
		// the reply reader's grammar, lone surrogates included, admits it too; only its depth count differs
		if err := projection.Check(data); err != nil && err.Reason != projection.ReasonDepth {
			t.Fatalf("strict accepted what the reply reader refuses (%s): %q", err.Reason, data)
		}
	})
}

func FuzzProfile(f *testing.F) {
	data, _ := json.Marshal(baseProfile())
	f.Add(data)
	f.Add([]byte(`{"name":"x"}`))
	withBody := bodyFixture(with(documents(countsDoc, "{ ping }"), "max_bytes", 100))
	withBody.profile["deny"] = append(withBody.profile["deny"].([]any), "GET /Graph")
	data, _ = json.Marshal(withBody.profile)
	f.Add(data)
	withBody.profile["routes"].(map[string]any)["check"] = map[string]any{"method": "GET", "path": "/Check",
		"body": shaped(submitShape())}
	withBody.profile["deny"] = append(withBody.profile["deny"].([]any), "POST /Graph/Admin/**", "PUT /Graph", "HEAD /**",
		"OPTIONS /Sessions", "DELETE /*", "PATCH /System/**")
	data, _ = json.Marshal(withBody.profile)
	f.Add(data)
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParseProfile(data)
		if err != nil {
			var ce *Error
			if !errors.As(err, &ce) {
				t.Fatalf("error type %T", err)
			}
			return
		}
		for _, d := range p.Deny {
			if !rules.KnownMethod(d.Method) {
				t.Fatalf("deny rule %q of a method the gateway never rules", d.Text)
			}
		}
		for _, r := range p.Routes {
			for _, d := range p.Deny {
				if d.Method == r.Rule.Method && d.Covers(r.Rule) {
					t.Fatalf("route %q covered by %q", r.Rule.Text, d.Text)
				}
			}
			documents := false
			if r.Body != nil {
				_, documents = r.Body.Matcher.(*matcher.Documents)
			}
			if m := r.Rule.Method; m != "POST" && m != "GET" || m == "POST" && r.Body == nil || m == "GET" && documents {
				t.Fatalf("route %q with body %v", r.Rule.Text, r.Body)
			}
		}
	})
}

func FuzzInstance(f *testing.F) {
	fx := newFixture()
	data, _ := json.Marshal(fx.cfg)
	f.Add(data)
	f.Add([]byte(`{"listen_host":"0.0.0.0"}`))
	fx.cfg["max_connections"] = 5
	fx.upstream(0)["max_connections"] = 4
	data, _ = json.Marshal(fx.cfg)
	f.Add(data)
	fx.upstream(0)["max_connections_per_peer"] = 2
	data, _ = json.Marshal(fx.cfg)
	f.Add(data)
	fx.upstream(0)["grants"] = []any{}
	data, _ = json.Marshal(fx.cfg)
	f.Add(data)
	r := fx.reader()
	f.Fuzz(func(t *testing.T, data []byte) {
		inst, err := Parse(data, r)
		if err != nil {
			var ce *Error
			if !errors.As(err, &ce) {
				t.Fatalf("error type %T", err)
			}
			if strings.Contains(err.Error(), upstreamKey[:12]) {
				t.Fatalf("error quotes the key file")
			}
			return
		}
		seen := map[string]bool{}
		conns := 0
		for _, u := range inst.Upstreams {
			if u.MaxConnections < 1 || u.MaxPerPeer < 0 || u.MaxPerPeer > u.MaxConnections {
				t.Fatalf("upstream %s: cap %d, per peer %d", u.ID, u.MaxConnections, u.MaxPerPeer)
			}
			conns += u.MaxConnections
			for _, g := range u.Grants {
				for _, k := range g.Keys {
					if seen[k.Digest] {
						t.Fatalf("digest reused")
					}
					seen[k.Digest] = true
				}
			}
		}
		if conns > inst.MaxConnections {
			t.Fatalf("caps sum to %d over a total of %d", conns, inst.MaxConnections)
		}
	})
}
