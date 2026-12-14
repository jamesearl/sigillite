package config

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/jamesearl/sigillite/credential"
)

const previousPath = "/run/secrets/sigillite/upstream.previous.key"

const previousKey = "ThrowawayPreviousKey0123456789ab"

func inbound(f *fixture, m map[string]any) { f.profile["inbound"] = m }

func outbound(f *fixture, m map[string]any) { f.profile["outbound"] = m }

func TestInboundHeaderForm(t *testing.T) {
	f := newFixture()
	inbound(f, map[string]any{"form": "header", "header": "X-Example-Key"})
	in := mustLoad(t, f).Upstreams[0].Profile.Inbound
	if in != (credential.Inbound{Form: "header", Header: "X-Example-Key"}) {
		t.Errorf("%+v", in)
	}
	inbound(f, map[string]any{"form": "header", "header": "Authorization", "scheme": "Bearer"})
	if in := mustLoad(t, f).Upstreams[0].Profile.Inbound; in != (credential.Inbound{Form: "header", Header: "Authorization", Scheme: "Bearer"}) {
		t.Errorf("%+v", in)
	}
	for _, m := range []map[string]any{
		{"form": "header"}, {"form": "header", "header": "X A"}, {"form": "header", "header": ""}, {"form": "header", "header": 5},
		{"form": "header", "header": "X-Example-Key", "scheme": ""}, {"form": "header", "header": "X-Example-Key", "scheme": "Bea rer"},
		{"form": "header", "header": "X-Example-Key", "param": "Token"}, {"form": "header", "header": "X-Example-Key", "Scheme": "Bearer"},
		{"form": "header", "header": "X-Example-Token"}, {"form": "header", "header": "x-legacy-token"},
	} {
		f := newFixture()
		inbound(f, m)
		assertRejected(t, f, m)
	}
}

func TestInboundQueryForm(t *testing.T) {
	f := newFixture()
	inbound(f, map[string]any{"form": "query", "param": "access_token"})
	if in := mustLoad(t, f).Upstreams[0].Profile.Inbound; in != (credential.Inbound{Form: "query", Param: "access_token"}) {
		t.Errorf("%+v", in)
	}
	for _, m := range []map[string]any{
		{"form": "query"}, {"form": "query", "param": ""}, {"form": "query", "param": "a b"},
		{"form": "query", "param": "access_token", "header": "Authorization"},
		// a refused query name, in any case, cannot also be the inbound one
		{"form": "query", "param": "ACCESS_KEY"},
	} {
		f := newFixture()
		inbound(f, m)
		assertRejected(t, f, m)
	}
}

func basicFixture() *fixture {
	f := newFixture()
	inbound(f, map[string]any{"form": "basic"})
	f.grant(0)["username"] = "consumer"
	return f
}

func TestInboundBasicForm(t *testing.T) {
	inst := mustLoad(t, basicFixture())
	if in := inst.Upstreams[0].Profile.Inbound; in != (credential.Inbound{Form: "basic", Header: "Authorization", Scheme: "Basic"}) {
		t.Errorf("%+v", in)
	}
	if g := inst.Upstreams[0].Grants[0]; g.Username != "consumer" {
		t.Errorf("%+v", g)
	}
	for i, edit := range []func(f *fixture){
		func(f *fixture) { f.profile["inbound"].(map[string]any)["header"] = "Authorization" },
		func(f *fixture) { f.profile["inbound"].(map[string]any)["scheme"] = "Basic" },
		func(f *fixture) { f.profile["refuse"].(map[string]any)["headers"] = []any{"authorization"} },
		func(f *fixture) { delete(f.grant(0), "username") },
	} {
		f := basicFixture()
		edit(f)
		assertRejected(t, f, fmt.Sprintf("basic edit %d", i))
	}
}

func TestGrantUsernames(t *testing.T) {
	for _, u := range []any{"", "a:b", ":", "café", "a\tb", "a\x00", "a\x7f", strings.Repeat("u", 65), 5, nil, []any{"u"}} {
		f := basicFixture()
		f.grant(0)["username"] = u
		assertRejected(t, f, u)
	}
	for _, u := range []string{"u", strings.Repeat("u", 64), "a b", `a"b\c`, "~!@#$%^&*()"} {
		f := basicFixture()
		f.grant(0)["username"] = u
		if got := mustLoad(t, f).Upstreams[0].Grants[0].Username; got != u {
			t.Errorf("%q: %q", u, got)
		}
	}
	f := newFixture()
	f.grant(0)["username"] = "consumer"
	assertRejected(t, f, "username on another form")
}

func TestInboundForms(t *testing.T) {
	for _, form := range []any{"Header", "cookie", 5} {
		f := newFixture()
		inbound(f, map[string]any{"form": form, "header": "X-Example-Key"})
		assertRejected(t, f, form)
	}
}

func TestOutboundQueryAndNoneForms(t *testing.T) {
	f := newFixture()
	outbound(f, map[string]any{"form": "query", "param": "apikey"})
	if o := mustLoad(t, f).Upstreams[0].Profile.Outbound; o.Form != "query" || o.Param != "apikey" || o.Header != "" {
		t.Errorf("%+v", o)
	}
	f = noneFixture()
	inst := mustLoad(t, f)
	if o := inst.Upstreams[0].Profile.Outbound; o.Form != "none" {
		t.Errorf("%+v", o)
	}
	if u := inst.Upstreams[0]; u.Key != "" || u.PreviousKey != "" {
		t.Errorf("%+v", u)
	}
	for _, m := range []map[string]any{
		{"form": "query"}, {"form": "query", "param": "a b"},
		{"form": "query", "param": "apikey", "template": "{key}"}, {"form": "query", "param": "apikey", "header": "X"},
		{"form": "none", "header": "X-Example-Key"}, {"form": "none", "template": "{key}"}, {"form": "None"},
	} {
		f := newFixture()
		outbound(f, m)
		assertRejected(t, f, m)
	}
}

func noneFixture() *fixture {
	f := newFixture()
	outbound(f, map[string]any{"form": "none"})
	delete(f.profile, "key_pattern")
	delete(f.upstream(0), "key_file")
	return f
}

func TestOutboundNoneKey(t *testing.T) {
	for i, edit := range []func(f *fixture){
		func(f *fixture) { f.profile["key_pattern"] = "[A-Za-z0-9]{16,128}" },
		func(f *fixture) { f.upstream(0)["key_file"] = keyPath },
		func(f *fixture) {
			f.upstream(0)["previous_key_file"] = previousPath
			f.files[previousPath] = []byte(previousKey)
		},
		func(f *fixture) { f.profile["auth_failure_statuses"] = []any{401} },
	} {
		f := noneFixture()
		edit(f)
		assertRejected(t, f, fmt.Sprintf("none edit %d", i))
	}
}

func TestOutboundReservedHeaders(t *testing.T) {
	for _, h := range []string{"Host", "content-length", "Proxy-Authorization"} {
		f := newFixture()
		f.profile["outbound"].(map[string]any)["header"] = h
		assertRejected(t, f, h)
	}
	for _, h := range []string{"X-Example-Key", "Proxy"} {
		f := newFixture()
		f.profile["outbound"].(map[string]any)["header"] = h
		if got := mustLoad(t, f).Upstreams[0].Profile.Outbound.Header; got != h {
			t.Errorf("%q", got)
		}
	}
}

func TestOutboundTemplates(t *testing.T) {
	for _, tpl := range []string{"Bearer", "\t{key}", "{key}\r\nX-Injected: 1"} {
		f := newFixture()
		f.profile["outbound"].(map[string]any)["template"] = tpl
		assertRejected(t, f, tpl)
	}
	f := newFixture()
	f.profile["outbound"].(map[string]any)["template"] = "{consumer} {key} {consumer}"
	if got := mustLoad(t, f).Upstreams[0].Profile.Outbound.Template.Render("c", "K"); got != "c K c" {
		t.Errorf("%q", got)
	}
}

func TestAuthFailureStatuses(t *testing.T) {
	if got := mustLoad(t, newFixture()).Upstreams[0].Profile.AuthFailure; len(got) != 1 || got[0] != 401 {
		t.Errorf("default %v", got)
	}
	for _, v := range []any{[]any{403}, []any{401, 403}, []any{403, 401}} {
		f := newFixture()
		f.profile["auth_failure_statuses"] = v
		if got := mustLoad(t, f).Upstreams[0].Profile.AuthFailure; jsonText(got) != jsonText(v) {
			t.Errorf("%v: %v", v, got)
		}
	}
	for _, v := range []any{[]any{}, []any{401, 401}, []any{401, 403, 401}, []any{400}, []any{402}, []any{404}, []any{"401"}, []any{401.5},
		"401", 401, nil, []any{nil}} {
		f := newFixture()
		f.profile["auth_failure_statuses"] = v
		assertRejected(t, f, v)
	}
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestPreviousUpstreamKey(t *testing.T) {
	f := newFixture()
	f.upstream(0)["previous_key_file"] = previousPath
	f.files[previousPath] = []byte(previousKey + "\n")
	if u := mustLoad(t, f).Upstreams[0]; u.Key != upstreamKey || u.PreviousKey != previousKey {
		t.Errorf("%q %q", u.Key, u.PreviousKey)
	}
	f.files[previousPath] = []byte(upstreamKey)
	assertRejected(t, f, "the current key again")
	f.files[previousPath] = []byte("Throwaway PreviousKey0123456789")
	if _, err := f.load(); err == nil || strings.Contains(err.Error(), "PreviousKey") {
		t.Errorf("%v", err)
	}
}

const (
	digestOne = "/run/secrets/sigillite/consumer.1.sha256"
	digestTwo = "/run/secrets/sigillite/consumer.2.sha256"
)

func rotating(f *fixture, entries ...map[string]any) {
	list := make([]any, len(entries))
	for i, e := range entries {
		list[i] = e
	}
	delete(f.grant(0), "digest_file")
	f.grant(0)["keys"] = list
	f.files[digestOne] = []byte(sha(keyA) + "\n")
	f.files[digestTwo] = []byte(sha(keyB) + "\n")
}

func TestGrantKeysAndLabels(t *testing.T) {
	inst := mustLoad(t, newFixture())
	if ks := inst.Upstreams[0].Grants[0].Keys; len(ks) != 1 || ks[0].Label != "consumer/upstream-a#1" || ks[0].Digest != sha(keyA) || ks[0].Retired {
		t.Errorf("a digest_file grant: %+v", ks)
	}
	f := newFixture()
	rotating(f, map[string]any{"n": 1, "digest_file": digestOne, "retired": true}, map[string]any{"n": 2, "digest_file": digestTwo})
	ks := mustLoad(t, f).Upstreams[0].Grants[0].Keys
	if len(ks) != 2 || *ks[0] != (Key{N: 1, Label: "consumer/upstream-a#1", Digest: sha(keyA), Retired: true}) ||
		*ks[1] != (Key{N: 2, Label: "consumer/upstream-a#2", Digest: sha(keyB)}) {
		t.Errorf("%+v %+v", ks[0], ks[1])
	}
	f = newFixture()
	rotating(f, map[string]any{"n": 9999, "digest_file": digestTwo, "retired": false})
	if ks := mustLoad(t, f).Upstreams[0].Grants[0].Keys; len(ks) != 1 || ks[0].Label != "consumer/upstream-a#9999" || ks[0].Retired {
		t.Errorf("%+v", ks)
	}
	// every key retired is a grant switched off, and loads
	f = newFixture()
	rotating(f, map[string]any{"n": 1, "digest_file": digestOne, "retired": true}, map[string]any{"n": 2, "digest_file": digestTwo, "retired": true})
	mustLoad(t, f)
}

func FuzzOutbound(f *testing.F) {
	for _, s := range []string{`{"form":"header","header":"X-Key","template":"Bearer {key}"}`, `{"form":"query","param":"k"}`,
		`{"form":"none"}`, `{"form":"header","header":"Proxy-A","template":"{key}"}`, `{"form":"header","header":"A","template":"{consumer}"}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := decodeStrict([]byte(s))
		if err != nil {
			return
		}
		p := &Profile{}
		if parseOutbound(v, p) != nil {
			return
		}
		switch p.Outbound.Form {
		case "header":
			out := p.Outbound.Template.Render("consumer-id", "KEYVALUE")
			if credential.ReservedHeader(p.Outbound.Header) || !credential.Token(p.Outbound.Header) ||
				strings.Count(out, "KEYVALUE") != strings.Count(s, "KEYVALUE")+1 {
				t.Fatalf("%s: %q %q", s, p.Outbound.Header, out)
			}
			for i := 0; i < len(out); i++ {
				if out[i] < 0x20 || out[i] > 0x7e {
					t.Fatalf("%s renders byte %#x", s, out[i])
				}
			}
		case "query":
			if !credential.QueryName(p.Outbound.Param) {
				t.Fatalf("%s: %q", s, p.Outbound.Param)
			}
		case "none":
		default:
			t.Fatalf("%s: form %q", s, p.Outbound.Form)
		}
	})
}
