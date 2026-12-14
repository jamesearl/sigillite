package config

import (
	"fmt"
	"strings"
	"testing"
)

func projectFixture(response any) *fixture {
	f := newFixture()
	f.profile["routes"].(map[string]any)["widgets"] = map[string]any{"method": "GET", "path": "/Widgets", "response": response}
	f.setGrants(grant("consumer", "sessions", "widgets"))
	return f
}

func keep(paths ...string) map[string]any {
	l := make([]any, len(paths))
	for i, p := range paths {
		l[i] = p
	}
	return map[string]any{"json_project": l}
}

func TestRouteResponse(t *testing.T) {
	inst := mustLoad(t, projectFixture(keep("[].id", "[].name", "[].urls")))
	routes := inst.Upstreams[0].Profile.Routes
	w := routes["widgets"]
	if w.Project == nil || strings.Join(w.Project.Paths(), ",") != "[].id,[].name,[].urls" {
		t.Fatalf("%+v", w)
	}
	if routes["sessions"].Project != nil || routes["ping"].Project != nil {
		t.Error("a route without a response rule projects")
	}
}

func TestRouteResponseShape(t *testing.T) {
	for _, c := range []any{
		nil, map[string]any{}, map[string]any{"json_project": nil}, map[string]any{"json_project": []any{}},
		map[string]any{"json_project": "[].id"}, map[string]any{"json_project": []any{1}},
		map[string]any{"json_project": []any{"[].id"}, "drop": []any{"[].x"}},
	} {
		assertRejected(t, projectFixture(c), c)
	}
}

func TestRouteResponseCaps(t *testing.T) {
	var paths []string
	for i := 0; i < 64; i++ {
		paths = append(paths, fmt.Sprintf("[].f%d", i))
	}
	mustLoad(t, projectFixture(keep(paths...)))
	assertRejected(t, projectFixture(keep(append(paths, "[].g")...)), "65 paths")
}

func TestRouteResponseErrorText(t *testing.T) {
	_, err := projectFixture(keep("[].a", "b")).load()
	if err == nil || err.Error() != `profile example: route widgets.response.json_project: paths "[].a" and "b" need one value to be an array and an object` {
		t.Errorf("%v", err)
	}
}
