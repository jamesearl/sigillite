package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadGrantKeys(t *testing.T, cfg any, upstream, consumer string) ([]KeyEntry, error) {
	t.Helper()
	path := writeConfig(t, cfg)
	var read []string
	entries, err := LoadGrantKeys(path, func(p string) ([]byte, error) {
		read = append(read, p)
		return ReadFile(p)
	}, upstream, consumer)
	if len(read) != 1 || read[0] != path {
		t.Errorf("read %q", read)
	}
	return entries, err
}

func TestLoadGrantKeys(t *testing.T) {
	one := map[string]any{"n": 1, "digest_file": digestOne, "retired": true}
	two := map[string]any{"n": 2, "digest_file": digestTwo}
	for name, edit := range map[string]func(f *fixture){
		"digest_file": func(f *fixture) {},
		"one entry":   func(f *fixture) { rotating(f, two) },
		"two entries": func(f *fixture) { rotating(f, one, two) },
		"reversed":    func(f *fixture) { rotating(f, two, one) },
		"n 9999":      func(f *fixture) { rotating(f, map[string]any{"n": 9999, "digest_file": digestOne, "retired": false}) },
	} {
		f := newFixture()
		edit(f)
		var want []KeyEntry
		for _, k := range mustLoad(t, f).Upstreams[0].Grants[0].Keys {
			want = append(want, KeyEntry{N: k.N, Retired: k.Retired})
		}
		// the digest files named in the fixture do not exist on disk
		got, err := loadGrantKeys(t, f.cfg, "upstream-a", "consumer")
		if err != nil || len(got) != len(want) {
			t.Fatalf("%s: %+v %v", name, got, err)
		}
		for i := range got {
			if _, err := os.Stat(got[i].DigestFile); err == nil || got[i].N != want[i].N || got[i].Retired != want[i].Retired {
				t.Errorf("%s: %+v, want %+v", name, got[i], want[i])
			}
		}
	}
}

// a grant written before its first key has an empty keys list: Load refuses it, the key maker finds no key
func TestLoadGrantKeysNoKey(t *testing.T) {
	f := newFixture()
	rotating(f)
	assertRejected(t, f, "an empty keys list")
	got, err := loadGrantKeys(t, f.cfg, "upstream-a", "consumer")
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("%#v %v", got, err)
	}
}

func TestLoadGrantKeysLookup(t *testing.T) {
	f := newFixture()
	f.setGrants(grant("consumer", "sessions"), grant("other", "ping"))
	second := map[string]any{"id": "upstream-b", "profile": "example", "listen_port": 8097,
		"target": map[string]any{"host": "upstream.example.test", "port": 8097}, "key_file": keyPath,
		"grants": []any{map[string]any{"consumer": "consumer", "routes": []any{"sessions"}, "keys": []any{
			map[string]any{"n": 4, "digest_file": "/run/secrets/sigillite/consumer.b.4.sha256", "retired": true},
			map[string]any{"n": 5, "digest_file": "/run/secrets/sigillite/consumer.b.5.sha256"}}}}}
	f.cfg["upstreams"] = append(f.cfg["upstreams"].([]any), second)
	f.files["/run/secrets/sigillite/consumer.b.4.sha256"] = []byte(sha(keyB))
	f.files["/run/secrets/sigillite/consumer.b.5.sha256"] = []byte(sha(sha("sigillite throwaway key d")))
	mustLoad(t, f)
	for _, c := range []struct {
		upstream, consumer, want string
	}{
		{"upstream-a", "consumer", "[{1 /run/secrets/sigillite/consumer.sha256 false}]"},
		{"upstream-a", "other", "[{1 /run/secrets/sigillite/other.sha256 false}]"},
		{"upstream-b", "consumer", "[{4 /run/secrets/sigillite/consumer.b.4.sha256 true} {5 /run/secrets/sigillite/consumer.b.5.sha256 false}]"},
	} {
		got, err := loadGrantKeys(t, f.cfg, c.upstream, c.consumer)
		if err != nil || fmt.Sprint(got) != c.want {
			t.Errorf("%s %s: %v %v", c.upstream, c.consumer, got, err)
		}
	}
	for _, c := range []struct{ upstream, consumer, want string }{
		{"upstream-c", "consumer", "upstream upstream-c: not in the config"},
		{"upstream-b", "other", "upstream upstream-b: no grant for consumer other"},
		{"upstream-a", "nobody", "upstream upstream-a: no grant for consumer nobody"},
		{"Upstream-a", "consumer", "upstream Upstream-a: not in the config"},
	} {
		got, err := loadGrantKeys(t, f.cfg, c.upstream, c.consumer)
		if got != nil || err == nil || err.Error() != c.want {
			t.Errorf("%s %s: %v %v", c.upstream, c.consumer, got, err)
		}
	}
}

func TestLoadGrantKeysBadInput(t *testing.T) {
	one := func() map[string]any { return map[string]any{"n": 1, "digest_file": digestOne} }
	two := func() map[string]any { return map[string]any{"n": 2, "digest_file": digestTwo} }
	cases := map[string]func(f *fixture){
		"three keys": func(f *fixture) {
			rotating(f, one(), two(), map[string]any{"n": 3, "digest_file": "/run/secrets/sigillite/consumer.3.sha256"})
			f.files["/run/secrets/sigillite/consumer.3.sha256"] = []byte(sha(keyC))
		},
		"keys not a list":      func(f *fixture) { rotating(f, one()); f.grant(0)["keys"] = one() },
		"keys null":            func(f *fixture) { rotating(f); f.grant(0)["keys"] = nil },
		"both forms":           func(f *fixture) { rotating(f, one()); f.grant(0)["digest_file"] = digestTwo },
		"neither form":         func(f *fixture) { delete(f.grant(0), "digest_file") },
		"repeated n":           func(f *fixture) { b := two(); b["n"] = 1; rotating(f, one(), b) },
		"missing n":            func(f *fixture) { a := one(); delete(a, "n"); rotating(f, a) },
		"missing digest":       func(f *fixture) { a := one(); delete(a, "digest_file"); rotating(f, a) },
		"unknown key":          func(f *fixture) { a := one(); a["label"] = "x"; rotating(f, a) },
		"entry a string":       func(f *fixture) { rotating(f, one()); f.grant(0)["keys"] = []any{digestOne} },
		"relative digest":      func(f *fixture) { a := one(); a["digest_file"] = "consumer.1.sha256"; rotating(f, a) },
		"digest not a string":  func(f *fixture) { a := one(); a["digest_file"] = 1; rotating(f, a) },
		"relative digest_file": func(f *fixture) { f.grant(0)["digest_file"] = "consumer.sha256" },
		"grant a string":       func(f *fixture) { f.upstream(0)["grants"] = []any{"consumer"} },
		"grants not a list":    func(f *fixture) { f.upstream(0)["grants"] = map[string]any{} },
		"no grants":            func(f *fixture) { delete(f.upstream(0), "grants") },
		"consumer off grammar": func(f *fixture) { f.grant(0)["consumer"] = "Consumer" },
		"consumer missing":     func(f *fixture) { delete(f.grant(0), "consumer") },
		"id off grammar":       func(f *fixture) { f.upstream(0)["id"] = "upstream_a" },
		"id too long":          func(f *fixture) { f.upstream(0)["id"] = strings.Repeat("a", 25) },
		"upstream a string":    func(f *fixture) { f.cfg["upstreams"] = []any{"upstream-a"} },
		"no upstreams":         func(f *fixture) { delete(f.cfg, "upstreams") },
		"empty upstreams":      func(f *fixture) { f.cfg["upstreams"] = []any{} },
	}
	for _, n := range []any{0, -1, 10000, "1", 1.5, nil, true} {
		n := n
		cases[jsonText(n)+" as n"] = func(f *fixture) { a := one(); a["n"] = n; rotating(f, a) }
	}
	for _, r := range []any{"true", 1, nil, []any{}} {
		r := r
		cases[jsonText(r)+" as retired"] = func(f *fixture) { a := one(); a["retired"] = r; rotating(f, a) }
	}
	for name, edit := range cases {
		f := newFixture()
		edit(f)
		assertRejected(t, f, name)
		got, err := loadGrantKeys(t, f.cfg, "upstream-a", "consumer")
		var ce *Error
		if got != nil || !errors.As(err, &ce) {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	for name, data := range map[string][]byte{
		"not json":      []byte(`{"upstreams":`),
		"not an object": []byte(`[]`),
		"duplicate key": []byte(`{"upstreams": [], "upstreams": []}`),
		"bom":           []byte("\xef\xbb\xbf{}"),
	} {
		if got, err := loadGrantKeys(t, data, "upstream-a", "consumer"); got != nil || err == nil {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	if _, err := LoadGrantKeys(filepath.Join(t.TempDir(), "absent.json"), ReadFile, "upstream-a", "consumer"); err == nil ||
		err.Error() != "config file unreadable" {
		t.Errorf("%v", err)
	}
	// what the key maker does not read may be off grammar
	f := newFixture()
	f.cfg["listen_host"] = "localhost"
	f.cfg["profiles"] = map[string]any{}
	f.upstream(0)["in_flight"] = "many"
	f.grant(0)["routes"] = []any{"absent"}
	if got, err := loadGrantKeys(t, f.cfg, "upstream-a", "consumer"); err != nil || len(got) != 1 {
		t.Errorf("%v %v", got, err)
	}
}

func TestNextKeyN(t *testing.T) {
	e := func(ns ...int) []KeyEntry {
		out := []KeyEntry{}
		for _, n := range ns {
			out = append(out, KeyEntry{N: n, DigestFile: fmt.Sprintf("/k/%d", n)})
		}
		return out
	}
	for _, c := range []struct {
		entries []KeyEntry
		want    int
	}{{nil, 1}, {e(), 1}, {e(1), 2}, {e(2), 3}, {e(7), 8}, {e(9998), 9999}} {
		if n, err := NextKeyN(c.entries); n != c.want || err != nil {
			t.Errorf("%v: %d %v", c.entries, n, err)
		}
	}
	for _, c := range []struct {
		entries []KeyEntry
		want    string
	}{
		{e(1, 2), "holds two keys"}, {e(2, 1), "holds two keys"}, {e(1, 9999), "holds two keys"},
		{e(9999), "9999 is the highest n"},
	} {
		if n, err := NextKeyN(c.entries); n != 0 || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %d %v", c.entries, n, err)
		}
	}
}

func TestValidID(t *testing.T) {
	for id, ok := range map[string]bool{"a": true, "0": true, "-": true, "a-b": true, strings.Repeat("a", 24): true,
		"": false, "A": false, "a b": false, "a_b": false, "a.b": false, "../a": false, " a": false, "a ": false, "a\n": false, "é": false,
		strings.Repeat("a", 25): false, "a\x00": false} {
		f := newFixture()
		f.grant(0)["consumer"] = id
		consumer, cerr := f.load()
		f = newFixture()
		f.upstream(0)["id"] = id
		upstream, uerr := f.load()
		if ValidID(id) != ok || (cerr == nil) != ok || (uerr == nil) != ok {
			t.Errorf("%q: ValidID %v, consumer %v, upstream %v", id, ValidID(id), cerr, uerr)
			continue
		}
		if ok && (consumer.Upstreams[0].Grants[0].Consumer != id || upstream.Upstreams[0].ID != id) {
			t.Errorf("%q: consumer %q, upstream %q", id, consumer.Upstreams[0].Grants[0].Consumer, upstream.Upstreams[0].ID)
		}
	}
}
