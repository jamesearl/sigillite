package config

import (
	"strings"
	"testing"

	"github.com/jamesearl/sigillite/body"
	"github.com/jamesearl/sigillite/matcher"
)

func submitShape() map[string]any {
	return map[string]any{"type": "object", "members": map[string]any{
		"kind": map[string]any{"required": true, "shape": map[string]any{"type": "string", "max_bytes": 8, "enum": []any{"one", "many"}}},
		"entries": map[string]any{"required": true, "shape": map[string]any{"type": "array", "max_items": 4, "items": map[string]any{
			"type": "object", "members": map[string]any{
				"name":  map[string]any{"required": true, "shape": map[string]any{"type": "string", "max_bytes": 16, "re": "[a-z]+"}},
				"count": map[string]any{"required": false, "shape": map[string]any{"type": "integer", "min": 0, "max": 9}},
			}}}},
	}}
}

func shaped(s any) map[string]any { return map[string]any{"json_shape": s} }

func loadErr(t *testing.T, f *fixture) string {
	t.Helper()
	_, err := f.load()
	if err == nil {
		t.Fatal("loaded")
	}
	return err.Error()
}

func TestShapeBodyRoute(t *testing.T) {
	r := mustLoad(t, bodyFixture(shaped(submitShape()))).Upstreams[0].Profile.Routes["counts"]
	if _, ok := r.Body.Matcher.(*matcher.Shape); !ok || r.Body.MaxBytes != body.MaxLength || r.Body.Retry || r.Answers != nil {
		t.Fatalf("%+v %+v", r.Body, r.Answers)
	}
	fwd, f := r.Body.Matcher.Match([]byte(` {"entries":[{"count":3,"name":"ab"}], "kind":"one"} `))
	if f != nil || string(fwd) != `{"entries":[{"count":3,"name":"ab"}],"kind":"one"}` || r.Body.Matcher.ContentType() != "application/json" {
		t.Errorf("%s %+v", fwd, f)
	}
	if _, f := r.Body.Matcher.Match([]byte(`{"entries":[{"name":"Ab"}],"kind":"one"}`)); f == nil || f.Reason != matcher.ReasonValue {
		t.Errorf("%+v", f)
	}
}

func TestShapeSchemaFaults(t *testing.T) {
	s := submitShape()
	s["members"].(map[string]any)["kind"].(map[string]any)["shape"] = map[string]any{"type": "string"}
	if got := loadErr(t, bodyFixture(shaped(s))); !strings.Contains(got, `route counts.body.json_shape: members."kind".shape: missing "max_bytes"`) {
		t.Errorf("%q", got)
	}
	short := map[string]any{"type": "object", "members": map[string]any{
		"k": map[string]any{"required": true, "shape": map[string]any{"type": "string", "min_bytes": 4, "max_bytes": 8}}}}
	if got := loadErr(t, bodyFixture(with(shaped(short), "max_bytes", 11))); !strings.Contains(got, "its shortest body is 12 bytes, over the limit of 11") {
		t.Errorf("%q", got)
	}
}

func TestShapePatternBounds(t *testing.T) {
	re := func(text string) map[string]any {
		return map[string]any{"type": "string", "max_bytes": 8, "re": text}
	}
	m := mustLoad(t, bodyFixture(shaped(re("a|b")))).Upstreams[0].Profile.Routes["counts"].Body.Matcher
	if _, f := m.Match([]byte(`"a"`)); f != nil {
		t.Errorf("%+v", f)
	}
	if _, f := m.Match([]byte(`"ab"`)); f == nil || f.Reason != matcher.ReasonValue {
		t.Errorf("an alternation matched past its anchors: %+v", f)
	}
	for _, text := range []string{"", strings.Repeat("a", maxPatternBytes+1)} {
		if got := loadErr(t, bodyFixture(shaped(re(text)))); !strings.Contains(got, "route counts.body.json_shape: re: ") {
			t.Errorf("%q: %q", text, got)
		}
	}
	mustLoad(t, bodyFixture(shaped(re(strings.Repeat("a", maxPatternBytes)))))
}

// a GET route may take a json_shape body rule; a documents rule stays on POST
func TestGETRouteBodyRule(t *testing.T) {
	f := newFixture()
	f.profile["routes"].(map[string]any)["check"] = map[string]any{"method": "GET", "path": "/Check",
		"body": shaped(map[string]any{"type": "object", "members": map[string]any{}})}
	f.setGrants(grant("consumer", "sessions", "check"))
	p := mustLoad(t, f).Upstreams[0].Profile
	r := p.Routes["check"]
	if r.Rule.Method != "GET" || r.Body == nil || !p.TakesBody {
		t.Fatalf("%+v", r)
	}
	if fwd, fl := r.Body.Matcher.Match([]byte(" { } ")); fl != nil || string(fwd) != "{}" {
		t.Errorf("%s %+v", fwd, fl)
	}
	f.profile["routes"].(map[string]any)["check"].(map[string]any)["body"] = documents("{}")
	if got := loadErr(t, f); !strings.Contains(got, "route check: a GET route's body rule is json_shape") {
		t.Errorf("%q", got)
	}
}

func TestGETRouteOverlap(t *testing.T) {
	empty := shaped(map[string]any{"type": "object", "members": map[string]any{}})
	for _, c := range []struct {
		bodyPath, plainPath string
		overlap             bool
	}{
		{"/Check", "/Check", true}, {"/Check/*", "/Check/x", true}, {"/Check/x", "/Check/*", true}, {"/Check/*", "/Check/*", true},
		{"/Check", "/check", true}, {"/Check", "/Check/x", false}, {"/Check/*", "/Other/x", false}, {"/Check/a", "/Check/b", false},
	} {
		f := newFixture()
		routes := f.profile["routes"].(map[string]any)
		routes["check"] = map[string]any{"method": "GET", "path": c.bodyPath, "body": empty}
		routes["plain"] = map[string]any{"method": "GET", "path": c.plainPath}
		f.setGrants(grant("consumer", "sessions", "check", "plain"))
		_, err := f.load()
		if c.overlap != (err != nil) || err != nil && !strings.Contains(err.Error(), "a GET route with a body rule and one without overlap") {
			t.Errorf("%v: %v", c, err)
		}
	}
	// a POST body route beside a GET route on its path is the documents layout and still loads
	f := bodyFixture(shaped(submitShape()))
	f.profile["routes"].(map[string]any)["read"] = map[string]any{"method": "GET", "path": "/Graph"}
	f.setGrants(grant("consumer", "sessions", "counts", "read"))
	mustLoad(t, f)
}
