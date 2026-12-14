package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/jamesearl/sigillite/matcher"
)

func pingShape(kinds ...any) map[string]any {
	return map[string]any{"type": "object", "members": map[string]any{
		"kind": map[string]any{"required": true, "shape": map[string]any{"type": "string", "max_bytes": 8, "enum": kinds}},
		"note": map[string]any{"required": false, "shape": map[string]any{"type": "string", "max_bytes": 64}},
	}}
}

func reply(status any, ctype any, body any) map[string]any {
	r := map[string]any{"status": status, "body": body}
	if ctype != nil {
		r["content_type"] = ctype
	}
	return r
}

func answer(name string, when any, r any) map[string]any {
	return map[string]any{"name": name, "when": map[string]any{"json_shape": when}, "reply": r}
}

func okAnswer(name string) map[string]any {
	return answer(name, pingShape("ping"), reply(200, "application/json", `{"status": "ok"}`))
}

func answerFixtureOn(b any, answers any) *fixture {
	f := bodyFixture(b)
	f.profile["routes"].(map[string]any)["counts"].(map[string]any)["answers"] = answers
	return f
}

func answerFixture(answers any) *fixture { return answerFixtureOn(shaped(submitShape()), answers) }

func answersOf(t *testing.T, f *fixture) []*Answer {
	t.Helper()
	return mustLoad(t, f).Upstreams[0].Profile.Routes["counts"].Answers
}

func TestAnswersLoad(t *testing.T) {
	as := answersOf(t, answerFixture([]any{okAnswer("ping"),
		answer("gone", pingShape("gone"), reply(410, nil, "")),
		answer("later", pingShape("ping", "later"), reply(202, "text/plain; charset=utf-8", "later\n"))}))
	if len(as) != 3 || as[0].Name != "ping" || as[1].Name != "gone" || as[2].Name != "later" {
		t.Fatalf("%+v", as)
	}
	if as[0].Status != 200 || as[0].ContentType != "application/json" || string(as[0].Body) != `{"status": "ok"}` {
		t.Errorf("%+v", as[0])
	}
	if as[1].Status != 410 || as[1].ContentType != "" || len(as[1].Body) != 0 {
		t.Errorf("%+v", as[1])
	}
	if as[2].Status != 202 || as[2].ContentType != "text/plain; charset=utf-8" || string(as[2].Body) != "later\n" {
		t.Errorf("%+v", as[2])
	}
	if _, f := as[0].Matcher.Match([]byte(`{"note":"x","kind":"ping"}`)); f != nil {
		t.Errorf("ping: %+v", f)
	}
	if _, f := as[0].Matcher.Match([]byte(`{"kind":"later"}`)); f == nil || f.Reason != matcher.ReasonValue {
		t.Errorf("later: %+v", f)
	}
}

// 200 to 203, and 4xx but the ones whose reply needs a header an answer cannot carry
func TestAnswerStatuses(t *testing.T) {
	for _, s := range []int{200, 201, 202, 203, 400, 402, 403, 404, 409, 410, 422, 429, 451, 499} {
		if as := answersOf(t, answerFixture([]any{answer("a", pingShape("ping"), reply(s, nil, ""))})); as[0].Status != s {
			t.Errorf("%d: %+v", s, as[0])
		}
	}
	for _, s := range []any{0, 100, 101, 199, 204, 205, 206, 226, 299, 300, 301, 304, 399, 401, 405, 407, 416, 426, 500, 502, 503,
		599, 600, -200, "200", 200.5, nil, true} {
		f := answerFixture([]any{answer("a", pingShape("ping"), reply(s, nil, ""))})
		if got := loadErr(t, f); !strings.Contains(got, "route counts.answers[0].reply.status") {
			t.Errorf("%v: %q", s, got)
		}
	}
}

func TestAnswerContentTypes(t *testing.T) {
	long := "application/" + strings.Repeat("x", 128-len("application/"))
	for _, c := range []string{"application/json", "Application/JSON; Charset=UTF-8", "text/plain", "text/plain;charset=utf-8",
		"text/plain ; charset=\"utf-8\"", "application/problem+json", "application/vnd.example.v1+json", long} {
		body := `{"status": "ok"}`
		if as := answersOf(t, answerFixture([]any{answer("a", pingShape("ping"), reply(200, c, body))})); as[0].ContentType != c {
			t.Errorf("%q: %+v", c, as[0])
		}
	}
	for _, c := range []any{"", " ", "application", "application/", "/json", "application/json;", "application/json; charset",
		"application/json; =utf-8", "application /json", "application/ json", " application/json", "application/json ",
		"application/json\r\nX-Injected: 1", "application/json\n", "text/plain; charset=\"utf\r-8\"", "application/jsön",
		"application/json\x00", "text/plain; charset=\"utf-8", long + "x", 1, nil, []any{"application/json"}} {
		f := answerFixture([]any{answer("a", pingShape("ping"), reply(200, c, "x"))})
		if c == nil {
			f = answerFixture([]any{answer("a", pingShape("ping"), map[string]any{"status": 200, "body": "x", "content_type": nil})})
		}
		if got := loadErr(t, f); !strings.Contains(got, "route counts.answers[0].reply.content_type") {
			t.Errorf("%q: %q", c, got)
		}
	}
}

func TestJSONAnswerBody(t *testing.T) {
	for _, c := range []struct{ ctype, body string }{
		{"application/json", ""},
		{"application/json", `{"a":1,"a":2}`},
		{"APPLICATION/JSON; charset=utf-8", `{"status": NaN}`},
		{"application/problem+json", `{"title":}`},
		{"application/json ; charset=utf-8", "ok"},
		{"application/json\t;charset=utf-8", "ok"},
	} {
		f := answerFixture([]any{answer("a", pingShape("ping"), reply(200, c.ctype, c.body))})
		if got := loadErr(t, f); !strings.Contains(got, "route counts.answers[0].reply.body") {
			t.Errorf("%q %q: %q", c.ctype, c.body, got)
		}
	}
	for _, c := range []struct {
		ctype any
		body  string
	}{{"application/json", `{"status": "ok"}`}, {"application/json", "[]"}, {"application/json", "null"},
		{"application/problem+json", ` {"title":"gone"} `}, {"text/plain", "not json"}, {nil, "not json"}, {"text/plain", ""}, {nil, ""}} {
		answersOf(t, answerFixture([]any{answer("a", pingShape("ping"), reply(200, c.ctype, c.body))}))
	}
}

func TestAnswerBodyLimit(t *testing.T) {
	at := strings.Repeat("x", 4096)
	if as := answersOf(t, answerFixture([]any{answer("a", pingShape("ping"), reply(200, "text/plain", at))})); len(as[0].Body) != 4096 {
		t.Errorf("%d", len(as[0].Body))
	}
	for _, b := range []any{at + "x", strings.Repeat("é", 2049), 1, nil, map[string]any{"status": "ok"}, []any{}} {
		f := answerFixture([]any{answer("a", pingShape("ping"), reply(200, "text/plain", b))})
		if got := loadErr(t, f); !strings.Contains(got, "route counts.answers[0].reply.body") {
			t.Errorf("%.20v: %q", b, got)
		}
	}
}

func TestAnswerReplyFields(t *testing.T) {
	for _, r := range []any{
		map[string]any{"status": 200},
		map[string]any{"body": ""},
		map[string]any{"status": 200, "body": "", "headers": map[string]any{}},
		map[string]any{"status": 200, "body": "", "Content_Type": "text/plain"},
		"200", nil, []any{},
	} {
		assertRejected(t, answerFixture([]any{answer("a", pingShape("ping"), r)}), r)
	}
}

func TestAnswerNames(t *testing.T) {
	for _, n := range []string{"a", "now_playing", "0", strings.Repeat("a", 24)} {
		if as := answersOf(t, answerFixture([]any{okAnswer(n)})); as[0].Name != n {
			t.Errorf("%q: %+v", n, as[0])
		}
	}
	for _, n := range []any{"", strings.Repeat("a", 25), "Now_playing", "now-playing", "now playing", "now.playing", "né", 1, nil} {
		a := okAnswer("x")
		a["name"] = n
		if got := loadErr(t, answerFixture([]any{a})); !strings.Contains(got, "route counts.answers[0].name") {
			t.Errorf("%v: %q", n, got)
		}
	}
	if got := loadErr(t, answerFixture([]any{okAnswer("ping"), okAnswer("gone"), okAnswer("ping")})); !strings.Contains(got,
		`route counts.answers[2].name: "ping" is used twice`) {
		t.Errorf("%q", got)
	}
}

func TestAnswersList(t *testing.T) {
	eight := make([]any, 8)
	for i := range eight {
		eight[i] = okAnswer(fmt.Sprintf("a%d", i))
	}
	if as := answersOf(t, answerFixture(eight)); len(as) != 8 || as[7].Name != "a7" {
		t.Errorf("%+v", as)
	}
	for _, l := range []any{append(append([]any{}, eight...), okAnswer("a8")), []any{}, nil, okAnswer("a"), "a", []any{"a"}, []any{nil}} {
		if got := loadErr(t, answerFixture(l)); !strings.Contains(got, "route counts.answers") {
			t.Errorf("%.40v: %q", l, got)
		}
	}
	for _, a := range []map[string]any{
		{"name": "a", "reply": reply(200, nil, "")},
		{"name": "a", "when": map[string]any{"json_shape": pingShape("ping")}},
		{"when": map[string]any{"json_shape": pingShape("ping")}, "reply": reply(200, nil, "")},
		{"name": "a", "when": map[string]any{"json_shape": pingShape("ping")}, "reply": reply(200, nil, ""), "status": 200},
	} {
		assertRejected(t, answerFixture([]any{a}), a)
	}
}

func TestAnswerWhen(t *testing.T) {
	for _, w := range []any{map[string]any{}, map[string]any{"query": map[string]any{}},
		map[string]any{"json_shape": pingShape("ping"), "headers": map[string]any{}},
		map[string]any{"graphql_documents": map[string]any{"documents": []any{"{ ping }"}}}, "x", nil} {
		a := okAnswer("a")
		a["when"] = w
		assertRejected(t, answerFixture([]any{a}), w)
	}
	bad := pingShape("ping")
	bad["members"].(map[string]any)["kind"].(map[string]any)["shape"] = map[string]any{"type": "string"}
	if got := loadErr(t, answerFixture([]any{okAnswer("a"), answer("b", bad, reply(200, nil, ""))})); !strings.Contains(got,
		`route counts.answers[1].when.json_shape: members."kind".shape: missing "max_bytes"`) {
		t.Errorf("%q", got)
	}
	long := pingShape("ping")
	long["members"].(map[string]any)["note"] = map[string]any{"required": true, "shape": map[string]any{"type": "string", "max_bytes": 64, "min_bytes": 64}}
	f := answerFixtureOn(with(shaped(submitShape()), "max_bytes", 64), []any{answer("a", long, reply(200, nil, ""))})
	if got := loadErr(t, f); !strings.Contains(got, "route counts.answers[0].when.json_shape: its shortest body") {
		t.Errorf("%q", got)
	}
}

func TestAnswersNeedJSONShape(t *testing.T) {
	f := newFixture()
	f.profile["routes"].(map[string]any)["sessions"].(map[string]any)["answers"] = []any{okAnswer("a")}
	if got := loadErr(t, f); !strings.Contains(got, "route sessions.answers: want a route with a json_shape body rule") {
		t.Errorf("%q", got)
	}
	if got := loadErr(t, answerFixtureOn(documents(countsDoc), []any{okAnswer("a")})); !strings.Contains(got, "route counts.answers: want a route with a json_shape body rule") {
		t.Errorf("%q", got)
	}
	h := newFixture()
	h.profile["routes"].(map[string]any)["check"] = map[string]any{"method": "GET", "path": "/Check",
		"body": shaped(map[string]any{"type": "object", "members": map[string]any{}}), "answers": []any{okAnswer("a")}}
	h.setGrants(grant("consumer", "sessions", "check"))
	if as := mustLoad(t, h).Upstreams[0].Profile.Routes["check"].Answers; len(as) != 1 {
		t.Errorf("%+v", as)
	}
}
