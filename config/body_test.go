package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jamesearl/sigillite/body"
	"github.com/jamesearl/sigillite/rules"
)

const (
	countsDoc  = "query {\n  counts {\n    widgets\n  }\n}"
	countsBody = `{"query":"query {\n  counts {\n    widgets\n  }\n}"}`
)

func documents(docs ...string) map[string]any {
	l := make([]any, len(docs))
	for i, d := range docs {
		l[i] = d
	}
	return map[string]any{"graphql_documents": map[string]any{"documents": l}}
}

func bodyFixture(b any) *fixture {
	f := newFixture()
	f.profile["routes"].(map[string]any)["counts"] = map[string]any{"method": "POST", "path": "/Graph", "body": b}
	f.setGrants(grant("consumer", "sessions", "counts"))
	return f
}

func with(b map[string]any, key string, v any) map[string]any {
	b[key] = v
	return b
}

func TestBodyRouteDefaults(t *testing.T) {
	inst := mustLoad(t, bodyFixture(documents(countsDoc, "{ ping }")))
	p := inst.Upstreams[0].Profile
	r := p.Routes["counts"]
	if r.Body == nil || r.Body.MaxBytes != body.MaxLength || r.Body.Retry || r.Rule.Text != "POST /Graph" {
		t.Fatalf("%+v %+v", r, r.Body)
	}
	fwd, f := r.Body.Matcher.Match([]byte(countsBody))
	if f != nil || string(fwd) != countsBody || r.Body.Matcher.ContentType() != "application/json" {
		t.Errorf("%s %+v", fwd, f)
	}
	if p.Routes["sessions"].Body != nil || p.Routes["ping"].Body != nil {
		t.Error("a route without a body rule takes one")
	}
	// a profile with a body route still refuses % in a query unless a route declares one
	if p.TakesQuery {
		t.Error("takes a query")
	}
}

func TestBodyRouteLimitAndRetry(t *testing.T) {
	for _, c := range []struct {
		max   int
		retry bool
	}{{len(countsBody), true}, {8192, false}} {
		r := mustLoad(t, bodyFixture(with(with(documents(countsDoc), "max_bytes", c.max), "retry", c.retry))).Upstreams[0].Profile.Routes["counts"]
		if r.Body.MaxBytes != c.max || r.Body.Retry != c.retry {
			t.Errorf("%v: %+v", c, r.Body)
		}
	}
	got := loadErr(t, bodyFixture(with(documents(countsDoc), "max_bytes", len(countsBody)-1)))
	if !strings.Contains(got, "route counts.body.graphql_documents") {
		t.Errorf("%q", got)
	}
}

func TestBodyRuleShape(t *testing.T) {
	for _, c := range []any{
		nil, map[string]any{}, map[string]any{"max_bytes": 100},
		map[string]any{"graphql_documents": nil}, map[string]any{"graphql_documents": map[string]any{}},
		map[string]any{"graphql_documents": map[string]any{"documents": []any{}}},
		map[string]any{"graphql_documents": map[string]any{"documents": "{}"}},
		map[string]any{"graphql_documents": map[string]any{"documents": []any{1}}},
		map[string]any{"graphql_documents": map[string]any{"documents": []any{"{}"}, "variables": map[string]any{}}},
		with(documents("{}"), "json_shape", submitShape()), with(documents("{}"), "max_body", 100),
		with(documents("{}"), "max_bytes", 0), with(documents("{}"), "max_bytes", 8193), with(documents("{}"), "max_bytes", "100"),
		with(documents("{}"), "retry", "true"), with(documents("{}"), "retry", nil),
	} {
		assertRejected(t, bodyFixture(c), c)
	}
}

func TestBodyRouteWithQueryAndResponse(t *testing.T) {
	f := bodyFixture(documents("{}"))
	route := f.profile["routes"].(map[string]any)["counts"].(map[string]any)
	route["query"] = map[string]any{"v": qp("[0-9]", false)}
	route["response"] = keep("data.counts")
	r := mustLoad(t, f).Upstreams[0].Profile.Routes["counts"]
	if r.Body == nil || r.Query == nil || r.Project == nil {
		t.Errorf("%+v", r)
	}
}

func TestBodyTarget(t *testing.T) {
	f := bodyFixture(documents("{}"))
	routes := f.profile["routes"].(map[string]any)
	routes["item"] = map[string]any{"method": "POST", "path": "/Items/*/Graph", "body": documents("{}")}
	// every route of the profile counts, the ungranted ones too: the target alone decides whether a body may come
	f.setGrants(grant("consumer", "sessions"))
	p := mustLoad(t, f).Upstreams[0].Profile
	if !p.TakesBody || mustLoad(t, newFixture()).Upstreams[0].Profile.TakesBody {
		t.Error("a profile takes a body when it has a body route, and only then")
	}
	for _, c := range []struct {
		method, path string
		want         bool
	}{
		{"POST", "/Graph", true}, {"POST", "/graph", true}, {"POST", "/GRAPH", true}, {"POST", "/Items/a-1/Graph", true},
		{"POST", "/Items/a_1/Graph", false}, {"GET", "/Graph", false}, {"PUT", "/Graph", false}, {"POST", "/Sessions", false},
		{"POST", "/Graph/x", false}, {"POST", "/", false}, {"HEAD", "/Graph", false},
	} {
		segments := strings.Split(c.path[1:], "/")
		if c.path == "/" {
			segments = nil
		}
		if got := p.BodyTarget(c.method, rules.Fold(segments, p.PathCase)); got != c.want {
			t.Errorf("%s %s: %v", c.method, c.path, got)
		}
	}
}

func TestLoneSurrogates(t *testing.T) {
	for _, text := range []string{`{"a":"\ud800"}`, `{"a":"\udc00"}`, `{"a":"x\uD800y"}`, `{"a":"\ud800\u0041"}`,
		`{"a":"\ud800\ud800"}`, `{"a":"\udc00\ud800"}`, `{"\ud800":1}`, `["\ud83d"]`, `{"a":["\\\ud800"]}`, `"\ude00"`,
		`{"a":"\udbff\ue000"}`, `{"a":"\ud800\n"}`} {
		if _, err := decodeStrict([]byte(text)); err == nil {
			t.Errorf("%s accepted", text)
		}
	}
	for _, text := range []string{`{"a":"\ud83d\ude00"}`, `{"a":"\uD83D\uDE00"}`, `{"a":"\\ud800"}`, `{"a":"\\\\ud800"}`,
		`{"\ud83d\ude00":"\u00e9"}`, `{"a":"\u0000\uffff\ue000\udbff\udfff"}`, `{"a":"ud800"}`, `{"a":"\\u"}`, `{"a":"\\\\"}`} {
		if _, err := decodeStrict([]byte(text)); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
	// the profile file holds the escape text itself
	for escape, ok := range map[string]bool{`\ud800`: false, `\udfff`: false, `\ud83d\ude00`: true} {
		f := bodyFixture(documents(`{ ` + escape + ` }`))
		data, _ := json.Marshal(f.profile)
		f.files[profilePath] = []byte(strings.Replace(string(data), strings.ReplaceAll(escape, `\`, `\\`), escape, 1))
		if _, err := f.load(); (err == nil) != ok {
			t.Errorf("%s: %v", escape, err)
		}
	}
}
