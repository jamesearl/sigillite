package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jamesearl/sigillite/rules"
)

const isoPattern = `[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z`

func qp(re string, required bool) map[string]any {
	return map[string]any{"re": re, "required": required}
}

func queryFixture(query any) *fixture {
	f := newFixture()
	f.profile["routes"].(map[string]any)["events"] = map[string]any{"method": "GET", "path": "/Events", "query": query}
	f.setGrants(grant("consumer", "sessions", "events"))
	return f
}

func eventsQuery() map[string]any {
	return map[string]any{"start": qp(isoPattern, true), "end": qp(isoPattern, true), "flag": qp("true|false", false),
		"size": qp("[1-9]|[1-4][0-9]|50", false)}
}

func eventsRoute(t *testing.T, inst *Instance) *Route {
	t.Helper()
	r := inst.Upstreams[0].Profile.Routes["events"]
	if r == nil || r.Query == nil {
		t.Fatalf("%+v", r)
	}
	return r
}

func TestRouteQuery(t *testing.T) {
	inst := mustLoad(t, queryFixture(eventsQuery()))
	p := inst.Upstreams[0].Profile
	if !p.TakesQuery || p.QueryCase != rules.Insensitive {
		t.Errorf("takes %v case %v", p.TakesQuery, p.QueryCase)
	}
	if p.Routes["sessions"].Query != nil {
		t.Error("a route without query declares one")
	}
	var got []string
	for _, prm := range eventsRoute(t, inst).Query.Params() {
		got = append(got, fmt.Sprintf("%s:%v", prm.Name, prm.Required))
	}
	if strings.Join(got, ",") != "end:true,flag:false,size:false,start:true" {
		t.Errorf("%v", got)
	}
	size := eventsRoute(t, inst).Query.Params()[2].Pattern
	for v, want := range map[string]bool{"50": true, "5": true, "51": false, "150": false, "500": false, "x5": false, "": false} {
		if size.MatchString(v) != want {
			t.Errorf("size %q: %v", v, !want)
		}
	}
	if mustLoad(t, newFixture()).Upstreams[0].Profile.TakesQuery {
		t.Error("a profile declaring no query takes one")
	}
}

func TestQueryCaseDefault(t *testing.T) {
	for _, c := range []struct {
		path, query string
		want        rules.Case
	}{{"insensitive", "", rules.Insensitive}, {"sensitive", "", rules.Sensitive}, {"insensitive", "sensitive", rules.Sensitive},
		{"sensitive", "insensitive", rules.Insensitive}} {
		f := queryFixture(eventsQuery())
		f.profile["path_case"] = c.path
		if c.query != "" {
			f.profile["query_case"] = c.query
		}
		pathCase := map[string]rules.Case{"insensitive": rules.Insensitive, "sensitive": rules.Sensitive}[c.path]
		if p := mustLoad(t, f).Upstreams[0].Profile; p.QueryCase != c.want || p.PathCase != pathCase {
			t.Errorf("%+v: %v", c, p.QueryCase)
		}
	}
	for _, bad := range []any{"Insensitive", nil} {
		f := queryFixture(eventsQuery())
		f.profile["query_case"] = bad
		assertRejected(t, f, bad)
	}
	// the field is the profile's even when no route declares a query
	f := newFixture()
	f.profile["query_case"] = "sensitive"
	if p := mustLoad(t, f).Upstreams[0].Profile; p.QueryCase != rules.Sensitive || p.TakesQuery {
		t.Errorf("%+v", p)
	}
}

func TestRouteQueryShape(t *testing.T) {
	for _, q := range []any{"x", nil, map[string]any{}} {
		assertRejected(t, queryFixture(q), q)
	}
	for _, prm := range []any{"x", map[string]any{"re": "x"}, map[string]any{"required": true},
		map[string]any{"re": "x", "required": true, "default": "x"}, map[string]any{"re": "x", "required": "true"},
		map[string]any{"re": "x", "required": nil}, map[string]any{"re": 5, "required": true}} {
		assertRejected(t, queryFixture(map[string]any{"start": prm}), prm)
	}
}

func TestQueryPatterns(t *testing.T) {
	for _, re := range []string{"", "[", "a{1001}", "x**",
		// each of these anchor escapes is invalid alone, so none can reach past the gateway's anchors
		"a)|(b", `\Qa`, `a\`,
		// over the length cap
		strings.Repeat("a", 257),
		// over the expanded size cap
		"(a{100}){100}", "a{1000}b{1000}c{48}", "((a|bc){30}){30}"} {
		assertRejected(t, queryFixture(map[string]any{"start": qp(re, true)}), re)
	}
	for _, c := range []struct {
		re   string
		in   []string
		out  []string
		what string
	}{
		{strings.Repeat("a", 256), []string{strings.Repeat("a", 256)}, []string{strings.Repeat("a", 255), ""}, "256 bytes"},
		{"a{1000}b{1000}c{47}", []string{strings.Repeat("a", 1000) + strings.Repeat("b", 1000) + strings.Repeat("c", 47)}, []string{"abc"}, "size at the cap"},
		{"(?s).{0,600}", []string{"", "x", strings.Repeat(":", 600)}, []string{strings.Repeat(":", 601)}, "a free label"},
		{"a|b", []string{"a", "b"}, []string{"ab", "a|b", ""}, "an alternation is matched whole"},
		{"^a$", []string{"a"}, []string{"", "aa"}, "anchors of its own"},
		{"(?i)true", []string{"true", "TRUE"}, []string{"truex"}, "flags"},
		{`\Qa.b\E`, []string{"a.b"}, []string{"axb"}, "a closed literal quote"},
		{"(?m)a$", []string{"a"}, []string{"a\nb", "ab"}, "a multi-line flag stays inside its group"},
		{`a\)|\(b`, []string{"a)", "(b"}, []string{"a", "b", "a)|(b"}, "escaped parentheses"},
	} {
		f := queryFixture(map[string]any{"start": qp(c.re, true)})
		inst, err := f.load()
		if err != nil {
			t.Errorf("%s: %v", c.what, err)
			continue
		}
		re := eventsRoute(t, inst).Query.Params()[0].Pattern
		for _, s := range c.in {
			if !re.MatchString(s) {
				t.Errorf("%s: %q refused", c.what, s[:min(len(s), 20)])
			}
		}
		for _, s := range c.out {
			if re.MatchString(s) {
				t.Errorf("%s: %q matched", c.what, s[:min(len(s), 20)])
			}
		}
	}
}

func TestQueryNames(t *testing.T) {
	for _, name := range []string{"", "a b", "a%41", "a+b", "a=b", "a&b", "a;b", "a/b", "\u00e9", "a\x00", strings.Repeat("a", 65)} {
		assertRejected(t, queryFixture(map[string]any{name: qp("x", false)}), name)
	}
	for _, name := range []string{"a", "a.b-c_D9", "_", "-", ".", "9", strings.Repeat("a", 64)} {
		inst, err := queryFixture(map[string]any{name: qp("x", false)}).load()
		if err != nil || eventsRoute(t, inst).Query.Params()[0].Name != name {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func TestQueryParameterCount(t *testing.T) {
	q := map[string]any{}
	for i := 0; i < 32; i++ {
		q[fmt.Sprintf("p%02d", i)] = qp("x", false)
	}
	if inst := mustLoad(t, queryFixture(q)); len(eventsRoute(t, inst).Query.Params()) != 32 {
		t.Error("32 parameters")
	}
	q["p32"] = qp("x", false)
	assertRejected(t, queryFixture(q), "33 parameters")
}

func TestQueryNameCollisions(t *testing.T) {
	q := map[string]any{"start": qp("x", true), "Start": qp("y", false)}
	assertRejected(t, queryFixture(q), "start and Start, insensitive")
	f := queryFixture(q)
	f.profile["query_case"] = "sensitive"
	if inst := mustLoad(t, f); len(eventsRoute(t, inst).Query.Params()) != 2 {
		t.Error("start and Start, sensitive")
	}
}

// a declared name is never a credential's: a refused one would be 400 before it is read, and one the inbound
// or outbound query form uses would let a request carry or override the credential
func TestQueryCredentialNames(t *testing.T) {
	for _, name := range []string{"AccessKey", "Access_Key"} {
		assertRejected(t, queryFixture(map[string]any{name: qp("x", false)}), name)
	}
	for _, name := range []string{"token", "TOKEN"} {
		f := queryFixture(map[string]any{name: qp("x", false)})
		f.profile["query_case"] = "sensitive"
		inbound(f, map[string]any{"form": "query", "param": "token"})
		assertRejected(t, f, "inbound "+name)
		f.profile["inbound"] = baseProfile()["inbound"]
		outbound(f, map[string]any{"form": "query", "param": "token"})
		assertRejected(t, f, "outbound "+name)
	}
	for _, name := range []string{"AccessKeys", "access-key", "tokens"} {
		f := queryFixture(map[string]any{name: qp("x", false)})
		inbound(f, map[string]any{"form": "query", "param": "token"})
		mustLoad(t, f)
	}
}

func TestQueryPerRoute(t *testing.T) {
	f := queryFixture(eventsQuery())
	f.profile["routes"].(map[string]any)["similar"].(map[string]any)["query"] = map[string]any{"limit": qp("[0-9]{1,3}", false)}
	f.setGrants(grant("consumer", "events", "similar", "sessions"))
	p := mustLoad(t, f).Upstreams[0].Profile
	if len(p.Routes["similar"].Query.Params()) != 1 || len(p.Routes["events"].Query.Params()) != 4 || p.Routes["ping"].Query != nil {
		t.Errorf("%+v", p.Routes)
	}
}

func FuzzProfileQuery(f *testing.F) {
	seed := func(q any, qcase string) {
		p := baseProfile()
		p["routes"].(map[string]any)["events"] = map[string]any{"method": "GET", "path": "/Events", "query": q}
		if qcase != "" {
			p["query_case"] = qcase
		}
		data, _ := json.Marshal(p)
		f.Add(data)
	}
	seed(eventsQuery(), "")
	seed(map[string]any{"a": qp("x)|(y", true)}, "sensitive")
	seed(map[string]any{"start": qp("x", true), "Start": qp("y", false)}, "sensitive")
	seed(map[string]any{"AccessKey": qp(".*", false)}, "")
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParseProfile(data)
		if err != nil {
			var ce *Error
			if !errors.As(err, &ce) {
				t.Fatalf("error type %T", err)
			}
			return
		}
		takes := false
		for _, r := range p.Routes {
			if r.Query == nil {
				continue
			}
			takes = true
			prev := ""
			for i, prm := range r.Query.Params() {
				if i > 0 && prm.Name <= prev {
					t.Fatalf("unsorted %q after %q", prm.Name, prev)
				}
				prev = prm.Name
				if s := prm.Pattern.String(); !strings.HasPrefix(s, "^(?:") || !strings.HasSuffix(s, ")$") {
					t.Fatalf("pattern %q", s)
				}
				if _, refused := p.Refuse.Form(func(string) bool { return false }, []string{prm.Name}); refused {
					t.Fatalf("a refused name declared: %q", prm.Name)
				}
			}
		}
		if takes != p.TakesQuery {
			t.Fatalf("takes %v, routes say %v", p.TakesQuery, takes)
		}
	})
}
