package gateway_test

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/jamesearl/sigillite/gatewaytest"
)

// a query fault takes its place in the request's order: the head grammar, refused credential forms and the
// body come before any key is read, the key before any rule, method and deny rules before the route's query,
// and the query before the in-flight cap
func TestQueryFaultOrder(t *testing.T) {
	grants := []gatewaytest.Grant{{Consumer: "consumer", Keys: []gatewaytest.Key{{N: 1, Key: consumerKey}, {N: 2, Key: otherKey, Retired: true}},
		Routes: []string{"sessions", "events", "pages"}}}
	f := startForms(t, queryProfile(nil), grants, upstreamKey, "", map[string]any{"timeout_s": 5, "in_flight": 1})
	send := func(raw []byte) gatewaytest.Response { return gatewaytest.Send(t, f.port, raw) }
	for _, c := range []struct {
		raw      []byte
		status   int
		reason   string
		consumer any
	}{
		{request("/Ev%65nts?AccessKey=x&label=%G1", nil, consumerKey, "GET", "HTTP/1.1", nil), 400, "syntax", nil},
		{request("/Events?label=%G1&AccessKey=x", nil, consumerKey, "GET", "HTTP/1.1", nil), 400, "credential_form:AccessKey", nil},
		{request("/Events?label=%G1", [][2]string{{"Content-Length", "2"}}, consumerKey, "GET", "HTTP/1.1", []byte("{}")), 400, "body", nil},
		{request("/Events?label=%G1&label=x", nil, wrongKey, "GET", "HTTP/1.1", nil), 401, "unknown_token", nil},
		{request("/Events?label=%G1", nil, otherKey, "GET", "HTTP/1.1", nil), 401, "retired", "consumer"},
		{request("/Events?label=%G1", nil, "", "GET", "HTTP/1.1", nil), 401, "no_token", nil},
		{request("/Events?label=%G1", nil, consumerKey, "HEAD", "HTTP/1.1", nil), 403, "method", "consumer"},
		{request("/Auth/Keys?label=%G1&&", nil, consumerKey, "GET", "HTTP/1.1", nil), 403, "deny:GET /Auth/**", "consumer"},
		{request("/Events/x?label=%G1", nil, consumerKey, "GET", "HTTP/1.1", nil), 403, "no_rule", "consumer"},
	} {
		r := send(c.raw)
		if last := f.s.LastLog(); r.Status != c.status || last["reason"] != c.reason || last["consumer"] != c.consumer {
			t.Errorf("%q: %d %v", strings.SplitN(string(c.raw), "\r\n", 2)[0], r.Status, last)
		}
	}
	f.forwarded()
	f.up.Hold()
	var wg sync.WaitGroup
	wg.Add(1)
	var held gatewaytest.Response
	go func() { defer wg.Done(); held = f.send("/Pages?page=1", qAuth) }()
	if !f.up.WaitFor(1) {
		t.Fatal("the held request never arrived")
	}
	f.expect(f.send("/Pages?page=1&page=1", qAuth), 400, "query_dup")
	f.expect(f.send("/Pages?size=51", qAuth), 403, "query")
	f.expect(f.send("/Pages?label=%00", qAuth), 400, "query_encoding")
	f.expect(f.send("/Pages?page=1", qAuth), 503, "busy")
	f.up.Release()
	wg.Wait()
	if held.Status != 200 {
		t.Errorf("held: %d", held.Status)
	}
	f.forwarded(f.bearer("/Pages?page=1"))
}

// a credential's name hidden by case, an escape or a `+` never reaches the upstream: a refused name in any case
// is 400 before the key is read, and every other spelling is an undeclared name; a value holding an escaped
// credential stays one value, and the outbound credential is the query's one part of its name, last
func TestQueryHiddenCredentialNames(t *testing.T) {
	profile := queryProfile(func(p map[string]any) {
		p["outbound"] = map[string]any{"form": "query", "param": "apikey"}
	})
	f := startForms(t, profile, queryGrants(), upstreamKey, "", nil)
	var cases []refusal
	for _, name := range []string{"accesskey", "ACCESSKEY", "Access_Key", "ACCESS_KEY"} {
		cases = append(cases, refusal{"/Events?" + qDates + "&" + name + "=" + consumerKey, 400, "credential_form:" +
			map[bool]string{true: "access_key", false: "AccessKey"}[strings.Contains(name, "_")], false})
	}
	for _, name := range []string{"Access+Key", "AccessKey+", "+AccessKey", "access%5Fkey", "%61ccesskey", "ACCESS%4BEY",
		"AccessKey%00", "AccessKey%20", "Access%2BKey", "apikey", "APIKEY", "ApiKey", "api%6Bey", "apikey+", "api+key", "%2Bapikey",
		"apikey%3D", "apikey.", "apikey_"} {
		cases = append(cases, refusal{"/Events?" + qDates + "&" + name + "=" + upstreamKey, 403, "query", true})
	}
	f.refused(cases...)
	declared := map[string]bool{"end": true, "flag": true, "label": true, "page": true, "plus": true, "size": true, "spaced": true, "start": true}
	for _, value := range []string{"%26apikey%3D" + upstreamKey, "x%26APIKEY%3Dx%23", "%26AccessKey%3Dx", "a%2Bapikey%3D1"} {
		f.expect(f.send("/Events?"+qDates+"&label="+value, qAuth), 200, nil)
		got := requestLines(f.up.Requests())
		f.up.Clear()
		if len(got) != 1 {
			t.Fatalf("%s: %q", value, got)
		}
		target := strings.Fields(got[0])[1]
		_, q, _ := strings.Cut(target, "?")
		parts := strings.Split(q, "&")
		for i, part := range parts {
			name, v, _ := strings.Cut(part, "=")
			last := i == len(parts)-1
			if last && (name != "apikey" || v != upstreamKey) || !last && !declared[name] {
				t.Errorf("%s: part %q of %q", value, part, q)
			}
		}
	}
	f.logOmits(consumerKey, upstreamKey)
}

func TestQuery32Parameters(t *testing.T) {
	params := map[string]any{}
	var names []string
	for i := 0; i < 32; i++ {
		name := fmt.Sprintf("p%02d", i)
		params[name] = qparam("[0-9]", i%2 == 0)
		names = append(names, name)
	}
	f := startQuery(t, func(p map[string]any) {
		p["routes"].(map[string]any)["pages"].(map[string]any)["query"] = params
	})
	var sent, want []string
	for i := 31; i >= 0; i-- {
		sent = append(sent, fmt.Sprintf("%s=%d", strings.ToUpper(names[i]), i%10))
	}
	sort.Strings(names)
	for i, n := range names {
		want = append(want, fmt.Sprintf("%s=%d", n, i%10))
	}
	f.expect(f.send("/Pages?"+strings.Join(sent, "&"), qAuth), 200, nil)
	f.forwarded(f.bearer("/Pages?" + strings.Join(want, "&")))
	f.refused(refusal{"/Pages?" + strings.Join(sent, "&") + "&p32=1", 403, "query", true},
		// p30 is required: without it the query is refused, without the optional p31 it passes
		refusal{"/Pages?" + strings.Join(append([]string{sent[0]}, sent[2:]...), "&"), 403, "query", true})
	f.expect(f.send("/Pages?"+strings.Join(sent[1:], "&"), qAuth), 200, nil)
	f.forwarded(f.bearer("/Pages?" + strings.Join(want[:31], "&")))
}
