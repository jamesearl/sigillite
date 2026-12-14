package config

import (
	"strings"
	"testing"
)

// a method the gateway answers 501 before any rule leaves a rule naming it nothing to decide, so such a rule, a
// typo of a real method included, is refused at load
func TestDenyRuleUnknownMethod(t *testing.T) {
	for _, m := range []string{"TRACE", "PROPFIND", "PSOT", "post"} {
		f := newFixture()
		f.profile["deny"] = append(f.profile["deny"].([]any), m+" /Admin/**")
		assertRejected(t, f, m)
	}
}

func TestPOSTRouteCoveredByDeny(t *testing.T) {
	for _, d := range []string{"POST /Graph", "POST /graph", "POST /Graph/**"} {
		f := bodyFixture(documents("{}"))
		f.profile["deny"] = append(f.profile["deny"].([]any), d)
		_, err := f.load()
		if err == nil || !strings.Contains(err.Error(), "route counts: POST /Graph is covered by deny rule "+d) {
			t.Errorf("%s: %v", d, err)
		}
	}
}

func TestDenyRuleOtherMethod(t *testing.T) {
	for _, d := range []string{"GET /Graph", "GET /Graph/**", "PUT /Graph", "DELETE /**", "PATCH /*", "HEAD /Graph",
		"OPTIONS /**", "POST /Graph/x", "POST /Graph/*/**", "POST /Other/**", "POST /Items/a_b/Graph"} {
		f := bodyFixture(documents("{}"))
		f.profile["routes"].(map[string]any)["item"] = map[string]any{"method": "POST", "path": "/Items/*/Graph", "body": documents("{}")}
		f.profile["deny"] = append(f.profile["deny"].([]any), d)
		p := mustLoad(t, f).Upstreams[0].Profile
		if p.Routes["counts"].Body == nil || p.Routes["item"].Body == nil {
			t.Errorf("%s: %+v", d, p.Routes)
		}
	}
	f := newFixture()
	f.profile["deny"] = append(f.profile["deny"].([]any), "POST /Sessions", "POST /System/**", "POST /**")
	if p := mustLoad(t, f).Upstreams[0].Profile; p.Routes["sessions"] == nil || p.Routes["ping"] == nil {
		t.Errorf("%+v", p.Routes)
	}
}

// the same path under two methods is two rules; the same text twice is still refused
func TestDuplicateDenyRules(t *testing.T) {
	f := newFixture()
	f.profile["deny"] = append(f.profile["deny"].([]any), "POST /Auth/**", "PUT /Auth/**", "DELETE /Auth/**")
	if p := mustLoad(t, f).Upstreams[0].Profile; len(p.Deny) != 10 {
		t.Errorf("%d rules", len(p.Deny))
	}
	g := newFixture()
	g.profile["deny"] = append(g.profile["deny"].([]any), "POST /Auth/**", "POST /Auth/**")
	assertRejected(t, g, "POST /Auth/** twice")
}
