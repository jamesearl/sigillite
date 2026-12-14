package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRevokeEmptyGrants(t *testing.T) {
	f := connFixture(2)
	f.upstream(1)["grants"] = []any{}
	inst := mustLoad(t, f)
	if g := inst.Upstreams[1].Grants; len(g) != 0 {
		t.Errorf("%v", g)
	}
	if len(inst.Upstreams[0].Grants) != 1 || caps(inst) != "8,8" {
		t.Errorf("%v %s", inst.Upstreams[0].Grants, caps(inst))
	}
	f = connFixture(2)
	f.upstream(0)["grants"] = []any{}
	f.upstream(1)["grants"] = []any{}
	mustLoad(t, f)
}

// missing is f's reader with one file gone, as a Secret entry removed from its volume leaves it
func missing(f *fixture, gone string) Reader {
	r := f.reader()
	return func(path string) ([]byte, error) {
		if path == gone {
			return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
		}
		return r(path)
	}
}

func parseWith(t *testing.T, f *fixture, read Reader) error {
	t.Helper()
	data, err := json.Marshal(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Parse(data, read)
	return err
}

func TestRevokeMissingDigestFile(t *testing.T) {
	const path = "/run/secrets/sigillite/consumer.sha256"
	f := newFixture()
	err := parseWith(t, f, missing(f, path))
	if err == nil {
		t.Fatal("loaded without its digest file")
	}
	msg := err.Error()
	for _, want := range []string{"digest_file: unreadable", "missing", "retired", "remove its grant"} {
		if !strings.Contains(msg, want) {
			t.Errorf("%q lacks %q", msg, want)
		}
	}
	if strings.Contains(msg, path) || strings.Contains(msg, "consumer.sha256") || strings.Contains(msg, sha(keyA)[:16]) {
		t.Errorf("%q quotes the file", msg)
	}
	f = newFixture()
	rotating(f, map[string]any{"n": 1, "digest_file": digestOne}, map[string]any{"n": 2, "digest_file": digestTwo})
	if err := parseWith(t, f, missing(f, digestTwo)); err == nil || !strings.Contains(err.Error(), "keys[1].digest_file: unreadable") ||
		!strings.Contains(err.Error(), "retired") {
		t.Errorf("%v", err)
	}
}

// the hint is for a missing digest file only: an unreadable one, and a missing upstream key file, keep the plain
// error
func TestRevokeHintScope(t *testing.T) {
	f := newFixture()
	r := f.reader()
	denied := func(path string) ([]byte, error) {
		if path == "/run/secrets/sigillite/consumer.sha256" {
			return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrPermission}
		}
		return r(path)
	}
	if err := parseWith(t, f, denied); err == nil || strings.Contains(err.Error(), "retired") || !strings.HasSuffix(err.Error(), "digest_file: unreadable") {
		t.Errorf("%v", err)
	}
	if err := parseWith(t, f, missing(f, keyPath)); err == nil || strings.Contains(err.Error(), "retired") || !strings.HasSuffix(err.Error(), "key_file: unreadable") {
		t.Errorf("%v", err)
	}
}

func listenerFixture(ports ...int) *fixture {
	f := connFixture(len(ports))
	for i, p := range ports {
		f.upstream(i)["listen_port"] = p
	}
	return f
}

func TestListeners(t *testing.T) {
	inst := mustLoad(t, listenerFixture(8096, 8097, 9000))
	got := inst.Listeners()
	want := Listeners{Host: "0.0.0.0", Ports: map[string]int{"upstream-a": 8096, "upstream-1": 8097, "upstream-2": 9000}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
}

func ls(host string, ports ...any) Listeners {
	l := Listeners{Host: host, Ports: map[string]int{}}
	for i := 0; i < len(ports); i += 2 {
		l.Ports[ports[i].(string)] = ports[i+1].(int)
	}
	return l
}

func TestListenersRestart(t *testing.T) {
	running := ls("0.0.0.0", "a", 1, "b", 2)
	for _, c := range []struct {
		name string
		next Listeners
		want []string
	}{
		{"same", ls("0.0.0.0", "a", 1, "b", 2), []string{}},
		{"removed", ls("0.0.0.0", "a", 1), []string{"removed:b"}},
		{"added", ls("0.0.0.0", "a", 1, "b", 2, "c", 3), []string{"added:c"}},
		{"moved", ls("0.0.0.0", "a", 1, "b", 3), []string{"moved:b"}},
		{"renamed on its port", ls("0.0.0.0", "a", 1, "c", 2), []string{"added:c", "removed:b"}},
		{"ports swapped", ls("0.0.0.0", "a", 2, "b", 1), []string{"moved:a", "moved:b"}},
		{"host", ls("127.0.0.1", "a", 1, "b", 2), []string{"listen_host"}},
		{"everything", ls("127.0.0.1", "a", 5, "c", 2, "d", 4), []string{"added:c", "added:d", "listen_host", "moved:a", "removed:b"}},
	} {
		got := running.Restart(c.next)
		if got == nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if !reflect.DeepEqual(running, ls("0.0.0.0", "a", 1, "b", 2)) {
		t.Errorf("%+v", running)
	}
}

func writeConfig(t *testing.T, doc any) string {
	t.Helper()
	data, ok := doc.([]byte)
	if !ok {
		var err error
		if data, err = json.Marshal(doc); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// the listeners of a config are read without its profiles, keys or digests, so a config whose secret files have
// changed since still names them; they equal what a whole load finds
func TestLoadListeners(t *testing.T) {
	f := listenerFixture(8096, 8097)
	want := mustLoad(t, f).Listeners()
	path := writeConfig(t, f.cfg)
	got, err := LoadListeners(path, ReadFile)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v %v", got, err)
	}
	f.upstream(0)["grants"] = []any{}
	f.upstream(1)["key_file"] = "/nonexistent/key"
	f.upstream(1)["in_flight"] = "many"
	f.cfg["profiles"] = map[string]any{}
	if got, err := LoadListeners(writeConfig(t, f.cfg), ReadFile); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v %v", got, err)
	}
}

func TestLoadListenersBadConfig(t *testing.T) {
	up := func(id any, port any) map[string]any { return map[string]any{"id": id, "listen_port": port} }
	cfg := func(host any, ups ...any) map[string]any {
		m := map[string]any{"upstreams": ups}
		if host != nil {
			m["listen_host"] = host
		}
		return m
	}
	for name, doc := range map[string]any{
		"not json":          []byte(`{"listen_host":`),
		"not an object":     []any{},
		"no host":           cfg(nil, up("a", 1)),
		"host off grammar":  cfg("localhost", up("a", 1)),
		"host ipv6":         cfg("::1", up("a", 1)),
		"no upstreams":      map[string]any{"listen_host": "0.0.0.0"},
		"empty upstreams":   cfg("0.0.0.0"),
		"upstream a string": cfg("0.0.0.0", "a"),
		"no id":             cfg("0.0.0.0", map[string]any{"listen_port": 1}),
		"id off grammar":    cfg("0.0.0.0", up("A", 1)),
		"id too long":       cfg("0.0.0.0", up(strings.Repeat("a", 25), 1)),
		"no port":           cfg("0.0.0.0", map[string]any{"id": "a"}),
		"port 0":            cfg("0.0.0.0", up("a", 0)),
		"port 65536":        cfg("0.0.0.0", up("a", 65536)),
		"port a string":     cfg("0.0.0.0", up("a", "1")),
		"port fractional":   cfg("0.0.0.0", up("a", 1.5)),
		"duplicate id":      cfg("0.0.0.0", up("a", 1), up("a", 2)),
		"duplicate port":    cfg("0.0.0.0", up("a", 1), up("b", 1)),
		"duplicate key":     []byte(`{"listen_host":"0.0.0.0","listen_host":"0.0.0.0","upstreams":[{"id":"a","listen_port":1}]}`),
	} {
		_, err := LoadListeners(writeConfig(t, doc), ReadFile)
		var ce *Error
		if err == nil || !errors.As(err, &ce) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := LoadListeners(filepath.Join(t.TempDir(), "absent.json"), ReadFile); err == nil {
		t.Error("an absent file")
	}
	// boundaries load
	got, err := LoadListeners(writeConfig(t, cfg("255.255.255.255", up("a", 1), up(strings.Repeat("b", 24), 65535))), ReadFile)
	if err != nil || fmt.Sprint(got.Ports) != fmt.Sprintf("map[a:1 %s:65535]", strings.Repeat("b", 24)) {
		t.Errorf("%+v %v", got, err)
	}
}
