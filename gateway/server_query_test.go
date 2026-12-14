package gateway_test

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
)

const isoRE = `[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z`

func qparam(re string, required bool) map[string]any {
	return map[string]any{"re": re, "required": required}
}

func queryProfile(edit func(p map[string]any)) []byte {
	return profileWith(func(p map[string]any) {
		p["outbound"] = bearerOut
		routes := p["routes"].(map[string]any)
		routes["events"] = map[string]any{"method": "GET", "path": "/Events", "query": map[string]any{
			"start": qparam(isoRE, true), "end": qparam(isoRE, true), "flag": qparam("true|false", false),
			"page": qparam("1", false), "size": qparam("[1-9]|[1-4][0-9]|50", false), "label": qparam("(?s).{0,600}", false),
			"plus": qparam(`a\+b`, false), "spaced": qparam("a b", false)}}
		routes["pages"] = map[string]any{"method": "GET", "path": "/Pages", "query": map[string]any{
			"page": qparam("1", false), "size": qparam("[1-9]|[1-4][0-9]|50", false), "label": qparam("(?s).{0,600}", false)}}
		if edit != nil {
			edit(p)
		}
	})
}

func queryGrants() []gatewaytest.Grant {
	return []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: []string{"sessions", "events", "pages"}}}
}

func startQuery(t *testing.T, edit func(p map[string]any)) *forms {
	return startForms(t, queryProfile(edit), queryGrants(), upstreamKey, "", nil)
}

var qAuth = [2]string{"Authorization", sdkHeader(consumerKey)}

const (
	qStart = "start=2030-11-01T00:00:00.000Z"
	qEnd   = "end=2030-11-30T23:59:59.999Z"
	qDates = qStart + "&" + qEnd
	cEnd   = "end=2030-11-30T23%3A59%3A59.999Z"
	cStart = "start=2030-11-01T00%3A00%3A00.000Z"
)

func (f *forms) bearer(target string) string {
	return f.head(target, "Authorization: Bearer "+upstreamKey)
}

// refused checks each target is refused with its status and reason, that the log names the consumer exactly
// when the key was matched first, and that nothing reached the upstream
func (f *forms) refused(cases ...refusal) {
	f.t.Helper()
	for _, c := range cases {
		r := f.send(c.target, qAuth)
		want := any(nil)
		if c.matched {
			want = "consumer"
		}
		if last := f.s.LastLog(); r.Status != c.status || last["reason"] != c.reason || last["consumer"] != want {
			f.t.Errorf("%s: %d %v, want %d %s", c.target, r.Status, last, c.status, c.reason)
		}
	}
	f.forwarded()
}

type refusal struct {
	target  string
	status  int
	reason  string
	matched bool
}

func TestQueryRefusals(t *testing.T) {
	f := startQuery(t, nil)
	f.refused(
		refusal{"/Pages?", 400, "query_syntax", true},
		refusal{"/Events?" + qDates + "&Start=2030-11-01T00:00:00.000Z", 400, "query_dup", true},
		refusal{"/Events", 403, "query", true},
		refusal{"/Pages?size=51", 403, "query", true},
		refusal{"/Events?" + qDates + "&label=%G1", 400, "query_encoding", true},
		// a parameter no route declares is refused for its name; its value is never decoded
		refusal{"/Events?" + qDates + "&other=%G1", 403, "query", true},
	)
	last := f.expect(f.send("/Events?"+qDates+"&%41ccessKey=x&a%3Ab=1&Extra_Name=1", qAuth), 403, "query")
	if !reflect.DeepEqual(last["query_keys"], []any{"start", "end", "<redacted>", "<redacted>", "Extra_Name"}) {
		t.Errorf("%v", last)
	}
	f.forwarded()
	// with names kept by case, Start is another name: undeclared, no duplicate
	k := startQuery(t, func(p map[string]any) { p["query_case"] = "sensitive" })
	k.refused(refusal{"/Events?" + qDates + "&Start=2030-11-01T00:00:00.000Z", 403, "query", true})
}

// the outbound query credential follows the declared parameters and is no part of the cap, so the key's length
// never moves the boundary a client can see
func TestQueryCaps(t *testing.T) {
	profile := queryProfile(func(p map[string]any) {
		p["outbound"] = map[string]any{"form": "query", "param": "apikey"}
	})
	f := startForms(t, profile, queryGrants(), upstreamKey, "", nil)
	at := "/Pages?label=" + strings.Repeat("a", 506)
	f.expect(f.send(at, qAuth), 200, nil)
	f.forwarded(f.head(at+"&apikey="+upstreamKey, ""))
	f.refused(refusal{at + "a", 400, "syntax", false})
	// each raw `:` leaves as %3A, so 508 raw bytes rebuild to 512
	f.expect(f.send("/Pages?label="+strings.Repeat("a", 500)+"::", qAuth), 200, nil)
	f.forwarded(f.head("/Pages?label="+strings.Repeat("a", 500)+"%3A%3A&apikey="+upstreamKey, ""))
	f.refused(refusal{"/Pages?label=" + strings.Repeat("a", 501) + "::", 400, "query_size", true})
}

func TestQueryCanonical(t *testing.T) {
	f := startQuery(t, nil)
	for _, c := range [][2]string{
		{"/Events?FLAG=true&END=2030-11-30T23%3a59%3a59.999Z&Size=50&start=2030-11-01T00:00:00.000Z&PAGE=1",
			"/Events?" + cEnd + "&flag=true&page=1&size=50&" + cStart},
		{"/Events?" + qDates + "&label=%c3%a9~*'()!$,;/:@?", "/Events?" + cEnd + "&label=%C3%A9~%2A%27%28%29%21%24%2C%3B%2F%3A%40%3F&" + cStart},
		// end, label, plus and spaced all sort before start
		{"/Events?" + qDates + "&spaced=a+b&plus=a%2Bb&label=1+1%2B1",
			"/Events?" + cEnd + "&label=1%201%2B1&plus=a%2Bb&spaced=a%20b&" + cStart},
		{"/Pages", "/Pages"}, {"/pages?SIZE=7&page=1", "/Pages?page=1&size=7"},
	} {
		f.expect(f.send(c[0], qAuth), 200, nil)
		f.forwarded(f.bearer(c[1]))
	}
}

func TestQueryPercentInPath(t *testing.T) {
	f := startQuery(t, nil)
	f.refused(refusal{"/Events%3F" + qDates, 400, "syntax", false}, refusal{"/%2e%2e/Pages", 400, "syntax", false},
		refusal{"/Sessions?x=%41", 403, "query", true})
}

func TestQueryInboundForm(t *testing.T) {
	profile := queryProfile(func(p map[string]any) {
		p["inbound"] = map[string]any{"form": "query", "param": "token"}
	})
	f := startForms(t, profile, queryGrants(), upstreamKey, "", nil)
	tok := "token=" + consumerKey
	for _, c := range []struct {
		target   string
		status   int
		reason   any
		consumer any
	}{
		{"/Events?" + qStart + "&" + tok + "&" + qEnd, 200, nil, "consumer"},
		{"/Pages?" + tok, 200, nil, "consumer"},
		{"/Events?" + tok + "&", 400, "query_syntax", "consumer"},
		{"/Events?" + tok, 403, "query", "consumer"},
		// on a profile that takes `%` in its query, an escaped query credential passes the syntax check: its name is
		// never decoded and its value is no token, so the key is unknown or absent and nothing is forwarded
		{"/Pages?%74oken=" + consumerKey, 401, "no_token", nil},
		{"/Pages?token%3D" + consumerKey, 401, "no_token", nil},
		{"/Pages?token=%" + consumerKey[1:], 401, "bad_token", nil},
		// the inbound query credential's name with a `+` is another name: alone it is no token, beside the credential it
		// is an undeclared name, and neither reaches the upstream
		{"/Pages?token+=" + consumerKey, 401, "no_token", nil},
		{"/Pages?" + tok + "&token+=" + consumerKey, 403, "query", "consumer"},
	} {
		r := f.send(c.target)
		if last := f.s.LastLog(); r.Status != c.status || last["reason"] != c.reason || last["consumer"] != c.consumer {
			t.Errorf("%s: %d %v, want %d %v", c.target, r.Status, last, c.status, c.reason)
		}
	}
	f.forwarded(f.bearer("/Events?"+cEnd+"&"+cStart), f.bearer("/Pages"))
	f.logOmits(consumerKey, upstreamKey)
}

func TestQueryLogHidesValues(t *testing.T) {
	f := startQuery(t, nil)
	f.expect(f.send("/Events?"+qDates+"&label=canary-"+otherKey+"%3A"+wrongKey, qAuth), 200, nil)
	f.forwarded(f.bearer("/Events?" + cEnd + "&label=canary-" + otherKey + "%3A" + wrongKey + "&" + cStart))
	f.refused(refusal{"/Events?" + qDates + "&label=canary-" + otherKey + "%G1", 400, "query_encoding", true},
		refusal{"/Events?" + qDates + "&size=canary-" + wrongKey, 403, "query", true})
	f.logOmits(otherKey, wrongKey, consumerKey, upstreamKey)
	if text := f.s.Out.String(); strings.Contains(text, "canary") || strings.Contains(text, "59.999Z") {
		t.Error("a value reached the log")
	}
}

// the state a request is judged by is the one current when its blank line arrives: a reload between its first
// byte and its last decides whether its query may hold `%`
func TestQueryReloadMidHead(t *testing.T) {
	up := gatewaytest.NewUpstream(t)
	spec := func(profile []byte, dir string) gatewaytest.MultiSpec {
		return gatewaytest.MultiSpec{Profiles: map[string][]byte{"p": profile}, Dir: dir,
			Upstreams: []gatewaytest.UpstreamSpec{{ID: "upstream", Profile: "p", Key: upstreamKey, Port: up.Port(),
				Grants: []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: []string{"sessions"}}}}}}
	}
	plain := formProfile(nil, bearerOut)
	taking := queryProfile(func(p map[string]any) {
		p["routes"].(map[string]any)["sessions"].(map[string]any)["query"] = map[string]any{"x": qparam("a:b", true)}
	})
	for _, c := range []struct {
		from, to []byte
		status   int
		reason   any
	}{{plain, taking, 200, nil}, {taking, plain, 400, "syntax"}} {
		s := gatewaytest.Start(t, gatewaytest.BuildMulti(t, spec(c.from, t.TempDir())), gateway.Options{ClientTimeout: 5 * time.Second})
		conn := gatewaytest.Connect(t, s.Port("upstream"))
		head := string(request("/Sessions?x=a%3Ab", nil, consumerKey, "GET", "HTTP/1.1", nil))
		conn.Write([]byte(head[:len(head)-2]))
		time.Sleep(50 * time.Millisecond)
		if pending := s.G.Reload(gatewaytest.BuildMulti(t, spec(c.to, t.TempDir()))); len(pending) != 0 {
			t.Fatal(pending)
		}
		conn.Write([]byte("\r\n"))
		r := gatewaytest.ParseResponse(gatewaytest.ReadToEOF(conn))
		if last := s.LastLog(); r.Status != c.status || last["reason"] != c.reason {
			t.Errorf("%d %v, want %d %v", r.Status, last, c.status, c.reason)
		}
	}
	reqs := requestLines(up.Requests())
	if len(reqs) != 1 || reqs[0] != "GET /Sessions?x=a%3Ab HTTP/1.1" {
		t.Errorf("%q", reqs)
	}
}

func TestQueryFirstRoute(t *testing.T) {
	profile := queryProfile(func(p map[string]any) {
		routes := p["routes"].(map[string]any)
		routes["plain"] = map[string]any{"method": "GET", "path": "/Dup"}
		routes["taking"] = map[string]any{"method": "GET", "path": "/Dup", "query": map[string]any{"page": qparam("1", false)}}
	})
	for _, c := range []struct {
		routes      []string
		plain, page int
	}{{[]string{"plain", "taking"}, 200, 403}, {[]string{"taking", "plain"}, 200, 200}} {
		f := startForms(t, profile, []gatewaytest.Grant{{Consumer: "consumer", Key: consumerKey, Routes: c.routes}}, upstreamKey, "", nil)
		if r := f.send("/Dup", qAuth); r.Status != c.plain {
			t.Errorf("%v /Dup: %d", c.routes, r.Status)
		}
		if r := f.send("/Dup?page=1", qAuth); r.Status != c.page {
			t.Errorf("%v /Dup?page=1: %d %v", c.routes, r.Status, f.s.LastLog())
		}
	}
}
