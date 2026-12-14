package gateway

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/credential"
	"github.com/jamesearl/sigillite/httphead"
	"github.com/jamesearl/sigillite/logline"
	"github.com/jamesearl/sigillite/rules"
)

func TestServerLogScrub(t *testing.T) {
	var out bytes.Buffer
	key := strings.Repeat("ab", 32)
	g := &Gateway{log: logline.NewLogger(&out, logline.NewScrubber([]string{"ThrowawayUpstreamKey0123456789ab"}))}
	serverLog{g}.Write([]byte("http: panic serving 127.0.0.1:1: " + key + " ThrowawayUpstreamKey0123\ngoroutine 1\n"))
	text := out.String()
	if strings.Contains(text, key) || strings.Contains(text, "ThrowawayU") || !strings.Contains(text, `"event":"server_error"`) ||
		strings.Count(text, "\n") != 1 {
		t.Errorf("%s", text)
	}
}

func TestDecide(t *testing.T) {
	for _, c := range []struct {
		deny, routes []string
		want         map[string]string
	}{
		{[]string{"GET /Auth/**", "GET /Sessions/*/**"}, []string{"GET /Sessions", "GET /System/Ping"}, map[string]string{
			"GET /Sessions": "/Sessions", "GET /system/ping": "/System/Ping", "POST /Auth/Keys": "method", "HEAD /Sessions": "method",
			"GET /Auth/Keys?x=1": "deny:GET /Auth/**", "GET /Sessions?x": "query", "GET /Sessions?": "query", "GET /Nope?x": "no_rule",
			"GET /Sessions/x": "deny:GET /Sessions/*/**"}},
		// a deny rule decides requests of its own method: beside a POST route on its path every GET stays denied, in a
		// grant with a GET route or without one, and the POST is the route's
		{[]string{"GET /Graph", "GET /Admin/**"}, []string{"POST /Graph", "POST /Admin/Run", "GET /Status"}, map[string]string{
			"POST /Graph": "/Graph", "POST /Admin/Run": "/Admin/Run", "GET /Graph": "deny:GET /Graph", "GET /GRAPH": "deny:GET /Graph",
			"GET /Admin/Run": "deny:GET /Admin/**", "GET /Admin": "deny:GET /Admin/**", "POST /Admin/Other": "no_rule", "HEAD /Graph": "method",
			"GET /Status": "/Status"}},
		{[]string{"GET /Graph", "GET /Admin/**"}, []string{"POST /Graph", "POST /Admin/Run"}, map[string]string{
			"POST /Graph": "/Graph", "POST /Admin/Run": "/Admin/Run", "GET /Graph": "method", "GET /Admin/Run": "method"}},
		{[]string{"POST /Graph/Admin/**", "POST /Console", "POST /Graph/Status", "PUT /Graph", "GET /Graph/Admin"},
			[]string{"POST /Graph", "GET /Graph/Status"}, map[string]string{
				"POST /graph": "/Graph", "GET /graph/status": "/Graph/Status", "POST /Graph/Admin": "deny:POST /Graph/Admin/**",
				"POST /graph/ADMIN": "deny:POST /Graph/Admin/**", "POST /Graph/Admin/x": "deny:POST /Graph/Admin/**",
				"POST /Console": "deny:POST /Console", "POST /Graph/Status": "deny:POST /Graph/Status", "POST /Graph/x": "no_rule",
				// a GET rule decides GETs only, and PUT is no method of the grant
				"GET /Graph/Admin": "deny:GET /Graph/Admin", "GET /Console": "no_rule", "GET /Graph": "no_rule", "PUT /Graph": "method"}},
	} {
		p, g := &config.Profile{}, &config.Grant{Consumer: "c"}
		for _, text := range c.deny {
			r, err := parseDeny(text)
			if err != nil {
				t.Fatal(err)
			}
			p.Deny = append(p.Deny, r)
		}
		for _, text := range c.routes {
			method, path, _ := strings.Cut(text, " ")
			r, err := newRoute(method, path)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range p.Deny {
				if d.Method == method && d.Covers(r.Rule) {
					t.Fatalf("%s covers %s", d.Text, text)
				}
			}
			g.Routes = append(g.Routes, r)
		}
		for line, want := range c.want {
			h, _, err := httphead.Parse([]byte(line + " HTTP/1.1\r\nHost: gateway.test\r\n\r\n"))
			if err != nil {
				t.Fatalf("%q: %+v", line, err)
			}
			target := h.Target
			route, path, _, f := decide(target, g, p)
			if strings.HasPrefix(want, "/") {
				if f != nil || route == nil || route.Rule.Method != target.Method || path != want {
					t.Errorf("%s with routes %v: %q %+v", line, c.routes, path, f)
				}
			} else if f == nil || f.reason != want || f.status != 403 {
				t.Errorf("%s with routes %v: %+v, want %s", line, c.routes, f, want)
			}
		}
	}
}

// the second key of a grant matches as the first does; a retired one is refused after the match, and a basic
// user is compared with the grant's own username outside the digest compare
func TestAuthenticate(t *testing.T) {
	inst := &config.Instance{Expires: time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)}
	a, b, c, unknown := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64)
	u := &config.Upstream{Grants: []*config.Grant{
		{Consumer: "alpha", Username: "alpha-user", Keys: []*config.Key{{N: 1, Label: "alpha/u#1", Digest: sum(a), Retired: true},
			{N: 2, Label: "alpha/u#2", Digest: sum(b)}}},
		{Consumer: "beta", Username: "beta-user", Keys: []*config.Key{{N: 7, Label: "beta/u#7", Digest: sum(c)}}}}}
	var now time.Time
	calls := 0
	g := &Gateway{clock: func() time.Time { return now },
		compare: func(x, y []byte) int { calls++; return subtle.ConstantTimeCompare(x, y) }}
	const live = -time.Microsecond
	for _, tc := range []struct {
		p           credential.Presented
		sinceExpiry time.Duration
		reason, key string
	}{
		{credential.Presented{Token: a, User: "alpha-user", HasUser: true}, live, "retired", "alpha/u#1"},
		{credential.Presented{Token: b, User: "alpha-user", HasUser: true}, live, "", "alpha/u#2"},
		{credential.Presented{Token: b, User: "beta-user", HasUser: true}, live, "bad_username", "alpha/u#2"},
		{credential.Presented{Token: b, User: "", HasUser: true}, live, "bad_username", "alpha/u#2"},
		{credential.Presented{Token: b, User: "alpha-use", HasUser: true}, live, "bad_username", "alpha/u#2"},
		{credential.Presented{Token: b, User: "alpha-userx", HasUser: true}, live, "bad_username", "alpha/u#2"},
		{credential.Presented{Token: a, User: "x", HasUser: true}, live, "bad_username", "alpha/u#1"},
		{credential.Presented{Token: c, User: "beta-user", HasUser: true}, live, "", "beta/u#7"},
		{credential.Presented{Token: c}, live, "", "beta/u#7"},
		{credential.Presented{Token: unknown}, live, "unknown_token", ""},
		{credential.Presented{Token: sum(c)}, live, "unknown_token", ""},
		{credential.Presented{Token: c}, 0, "expired", "beta/u#7"},
		{credential.Presented{Token: c}, 400 * 24 * time.Hour, "expired", "beta/u#7"},
		{credential.Presented{Token: unknown}, 0, "unknown_token", ""},
	} {
		now, calls = inst.Expires.Add(tc.sinceExpiry), 0
		gr, key, f := g.authenticate(inst, u, tc.p)
		consumer, _, _ := strings.Cut(tc.key, "/")
		switch {
		case tc.reason == "":
			if f != nil || gr.Consumer != consumer || key.Label != tc.key {
				t.Errorf("%+v: %+v %+v %+v", tc, gr, key, f)
			}
		case f == nil || f.reason != tc.reason || f.status != 401:
			t.Errorf("%+v: %+v", tc, f)
		case tc.key == "":
			if f.consumer != nil || f.key != nil {
				t.Errorf("%+v: %+v", tc, f)
			}
		case *f.consumer != consumer || *f.key != tc.key:
			t.Errorf("%+v: %s %s", tc, *f.consumer, *f.key)
		}
		if calls != 3 {
			t.Errorf("%+v: %d compares", tc, calls)
		}
	}
}

func TestDefaults(t *testing.T) {
	if reflect.ValueOf(bytes.Equal).Pointer() == reflect.ValueOf(subtle.ConstantTimeCompare).Pointer() {
		t.Fatal("bytes.Equal and subtle.ConstantTimeCompare share a pointer")
	}
	inst := &config.Instance{MaxConnections: 16, Upstreams: []*config.Upstream{{ID: "u", MaxConnections: 16, InFlight: 8}}}
	g := New(inst, Options{Out: &bytes.Buffer{}})
	if reflect.ValueOf(g.compare).Pointer() != reflect.ValueOf(subtle.ConstantTimeCompare).Pointer() {
		t.Error("compare is another function")
	}
	if reflect.ValueOf(g.acceptWait).Pointer() != reflect.ValueOf(time.After).Pointer() {
		t.Error("acceptWait is another function")
	}
	if g.timeout != ClientTimeout || g.caps["u"].max != 16 || firstPoll != 500*time.Microsecond || maxPoll != 20*time.Millisecond ||
		acceptFirst != 5*time.Millisecond || acceptMax != time.Second || g.limits.burst != LogBurst || logWindow != time.Second {
		t.Errorf("%v %d %v %v %v %v %d", g.timeout, g.caps["u"].max, firstPoll, maxPoll, acceptFirst, acceptMax, g.limits.burst)
	}
}

func parseDeny(text string) (rules.Rule, error) {
	return rules.Parse(text, true, rules.Insensitive)
}

func newRoute(method, path string) (*config.Route, error) {
	r, err := rules.New(method, path, false, rules.Insensitive)
	return &config.Route{ID: strings.ToLower(path), Rule: r}, err
}

func sum(k string) string {
	s := sha256.Sum256([]byte(k))
	return hex.EncodeToString(s[:])
}
