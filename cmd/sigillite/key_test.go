package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/credential"
	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/gatewaytest"
	"github.com/jamesearl/sigillite/logline"
)

type keyRun struct {
	code      int
	out, errs string
	// key is the file's content after a run that exits 0
	key string
}

func keyNewRun(t *testing.T, path string, args ...string) keyRun {
	t.Helper()
	code, out, errs := runIn(append([]string{"key", "new", "--out", path}, args...)...)
	r := keyRun{code: code, out: out, errs: errs}
	if code == 0 {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%v; stderr %q", err, errs)
		}
		r.key = string(data)
	}
	return r
}

func keyWindows(key, text string) []string {
	var out []string
	for i := 0; i+8 <= len(key); i++ {
		if strings.Contains(text, key[i:i+8]) {
			out = append(out, key[i:i+8])
		}
	}
	return out
}

var hexRun = regexp.MustCompile(`[0-9a-f]{32,}`)

// keyDir is a new directory only its owner can write to, whatever the umask, named short enough that a path in
// it is never redacted from a log line (t.TempDir's names run past 32 letters and digits)
func keyDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sigk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func stderrLine(t *testing.T, errs string) map[string]any {
	t.Helper()
	var rec map[string]any
	if strings.Count(errs, "\n") != 1 || !strings.HasSuffix(errs, "\n") || json.Unmarshal([]byte(errs), &rec) != nil {
		t.Errorf("stderr %q", errs)
	}
	return rec
}

func labels() []string { return []string{"--consumer", "consumer", "--upstream", "upstream"} }

func TestKeyNew(t *testing.T) {
	dir := keyDir(t)
	path := filepath.Join(dir, "consumer.upstream.key")
	r := keyNewRun(t, path)
	if r.code != 0 {
		t.Fatalf("%d %q", r.code, r.errs)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", info.Mode(), err)
	}
	if !credential.ValidToken(r.key) || len(r.key) != credential.TokenLen {
		t.Errorf("%d bytes, valid %v", len(r.key), credential.ValidToken(r.key))
	}
	again := keyNewRun(t, filepath.Join(dir, "again.key"))
	if again.code != 0 || again.key == r.key || !credential.ValidToken(again.key) {
		t.Errorf("%d, the same key twice: %v", again.code, again.key == r.key)
	}
	// a parent its owner alone writes to, by any mode, through a symlink too
	for i, mode := range []os.FileMode{0o700, 0o755, os.ModeSticky | 0o755} {
		sub := filepath.Join(dir, fmt.Sprintf("mode%d", i))
		os.Mkdir(sub, 0o700)
		os.Chmod(sub, mode)
		if r := keyNewRun(t, filepath.Join(sub, "k.key")); r.code != 0 || !credential.ValidToken(r.key) {
			t.Errorf("%o: %d %q", mode, r.code, r.errs)
		}
	}
	os.Symlink(filepath.Join(dir, "mode0"), filepath.Join(dir, "link"))
	if r := keyNewRun(t, filepath.Join(dir, "link", "k2.key")); r.code != 0 {
		t.Errorf("a symlinked private parent: %d %q", r.code, r.errs)
	}
}

func TestKeyNewOutput(t *testing.T) {
	dir := keyDir(t)
	for i, c := range []struct {
		args  []string
		entry string
	}{
		{nil, `{"n": N, "digest_file": "DIR/CONSUMER.UPSTREAM.N.sha256"}`},
		{labels(), `{"n": N, "digest_file": "DIR/consumer.upstream.N.sha256"}`},
		{[]string{"--upstream", strings.Repeat("u", 24), "--consumer", "-"}, `{"n": N, "digest_file": "DIR/-.` + strings.Repeat("u", 24) + `.N.sha256"}`},
	} {
		path := filepath.Join(dir, fmt.Sprintf("%d.key", i))
		r := keyNewRun(t, path, c.args...)
		lines := strings.Split(r.out, "\n")
		if r.code != 0 || len(lines) != 3 || lines[2] != "" {
			t.Fatalf("%d %q %q", r.code, r.out, r.errs)
		}
		if lines[0] != sha256Hex(r.key) || lines[1] != c.entry {
			t.Errorf("%q, want the digest and %s", r.out, c.entry)
		}
		// a placeholder entry is never valid JSON, so it cannot load by mistake
		if json.Valid([]byte(lines[1])) {
			t.Errorf("%s parses", lines[1])
		}
		rec := stderrLine(t, r.errs)
		if rec["event"] != "key_written" || rec["out"] != path {
			t.Errorf("%v", rec)
		}
	}
}

func TestKeyNewOutputHidesKey(t *testing.T) {
	// the check finds 8 bytes of a key's start, middle or end, and the whole key
	planted := gatewaytest.FakeKey("sigillite planted key")
	for _, text := range []string{planted[:8], "x" + planted[28:36] + "y", `{"n": 1, "k": "` + planted[56:] + `"}`, planted} {
		if len(keyWindows(planted, text)) == 0 {
			t.Fatalf("the check missed %q", text)
		}
	}
	if w := keyWindows(planted, "no key here "+planted[:7]); len(w) != 0 {
		t.Fatalf("%q", w)
	}
	dir := keyDir(t)
	cfg := gatewaytest.Write(t, spec(1, 8096))
	for i, args := range [][]string{nil, labels(), append(labels(), "--config", cfg)} {
		r := keyNewRun(t, filepath.Join(dir, fmt.Sprintf("%d.key", i)), args...)
		if r.code != 0 || !credential.ValidToken(r.key) {
			t.Fatalf("%d %q", r.code, r.errs)
		}
		if w := keyWindows(r.key, r.out+r.errs); len(w) != 0 {
			t.Errorf("%v: key windows %q in the output", args, w)
		}
	}
}

func TestKeyNewNumber(t *testing.T) {
	entry := func(n int, file string) string {
		data, _ := json.Marshal(file)
		return fmt.Sprintf(`{"n": %d, "digest_file": %s}`, n, data)
	}
	keys := func(ks ...gatewaytest.Key) []gatewaytest.Grant {
		return []gatewaytest.Grant{{Consumer: "consumer", Routes: []string{"sessions"}, Keys: ks}}
	}
	for _, c := range []struct {
		name   string
		grants []gatewaytest.Grant
		// noKeys writes the grant with an empty keys list, a grant written before its first key
		noKeys bool
		n      int
	}{
		{"no key yet", nil, true, 1},
		{"one entry", keys(gatewaytest.Key{N: 1, Key: consumerKey}), false, 2},
		{"one retired entry", keys(gatewaytest.Key{N: 5, Key: consumerKey, Retired: true}), false, 6},
	} {
		dir := keyDir(t)
		s := spec(1, 8096)
		s.Dir = dir
		if c.grants != nil {
			s.Grants = c.grants
		}
		if c.noKeys {
			listen := s.Edit
			s.Edit = func(cfg map[string]any) {
				listen(cfg)
				g := cfg["upstreams"].([]any)[0].(map[string]any)["grants"].([]any)[0].(map[string]any)
				delete(g, "digest_file")
				g["keys"] = []any{}
			}
		}
		path := gatewaytest.Write(t, s)
		want := entry(c.n, "DIR/consumer.upstream."+fmt.Sprint(c.n)+".sha256")
		if !c.noKeys {
			want = entry(c.n, filepath.Join(dir, fmt.Sprintf("consumer.upstream.%d.sha256", c.n)))
		}
		r := keyNewRun(t, filepath.Join(keyDir(t), "k.key"), append(labels(), "--config", path)...)
		lines := strings.Split(r.out, "\n")
		if r.code != 0 || len(lines) != 3 || lines[0] != sha256Hex(r.key) || lines[1] != want {
			t.Errorf("%s: %d %q %q, want %s", c.name, r.code, r.out, r.errs, want)
		}
	}
	// the profiles and secret files the config names may be absent, as on the machine that makes the key
	dir := keyDir(t)
	s := spec(1, 8096)
	s.Dir = dir
	path := gatewaytest.Write(t, s)
	for _, name := range []string{"profile.json", "upstream.key", "consumer-consumer.sha256"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	r := keyNewRun(t, filepath.Join(keyDir(t), "k.key"), append(labels(), "--config", path)...)
	if want := entry(2, filepath.Join(dir, "consumer.upstream.2.sha256")); r.code != 0 || !strings.HasSuffix(r.out, "\n"+want+"\n") {
		t.Errorf("%d %q %q", r.code, r.out, r.errs)
	}
}

// assertRefused checks a refusal: exit 2, nothing on stdout, one key_error line that holds nothing key-shaped
func assertRefused(t *testing.T, name string, r keyRun, want string) {
	t.Helper()
	rec := stderrLine(t, r.errs)
	if r.code != 2 || r.out != "" || rec["event"] != "key_error" || !strings.Contains(fmt.Sprint(rec["error"]), want) ||
		hexRun.MatchString(r.errs) || strings.Contains(r.errs, logline.Redacted) {
		t.Errorf("%s: %d %q %q, want %q", name, r.code, r.out, r.errs, want)
	}
}

func assertAbsent(t *testing.T, name, path string) {
	t.Helper()
	if _, err := os.Lstat(path); err == nil {
		t.Errorf("%s: %s was created", name, path)
	}
}

func TestKeyNewExistingPath(t *testing.T) {
	dir := keyDir(t)
	planted := gatewaytest.FakeKey("sigillite planted key")
	target := filepath.Join(dir, "target.key")
	os.WriteFile(target, []byte(planted), 0o640)
	os.Chmod(target, 0o640)
	unchanged := func(name string) {
		t.Helper()
		info, err := os.Lstat(target)
		data, _ := os.ReadFile(target)
		if err != nil || string(data) != planted || info.Mode().Perm() != 0o640 {
			t.Errorf("%s: the target changed", name)
		}
	}
	r := keyNewRun(t, target)
	assertRefused(t, "existing", r, "exists")
	if w := keyWindows(planted, r.errs); len(w) != 0 {
		t.Errorf("the existing file quoted: %q", w)
	}
	unchanged("existing")
	empty := filepath.Join(dir, "empty.key")
	os.WriteFile(empty, nil, 0o600)
	assertRefused(t, "empty", keyNewRun(t, empty), "exists")
	if data, err := os.ReadFile(empty); err != nil || len(data) != 0 {
		t.Errorf("%q %v", data, err)
	}
	// a live symlink, to the key file, and a dangling one, whose target is never made
	live := filepath.Join(dir, "live.key")
	os.Symlink(target, live)
	assertRefused(t, "live symlink", keyNewRun(t, live), "exists")
	unchanged("live symlink")
	dangling := filepath.Join(dir, "dangling.key")
	os.Symlink(filepath.Join(dir, "never.key"), dangling)
	assertRefused(t, "dangling symlink", keyNewRun(t, dangling), "exists")
	assertAbsent(t, "dangling symlink", filepath.Join(dir, "never.key"))
	for _, link := range []string{live, dangling} {
		if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s: %v %v", link, info, err)
		}
	}
	// a directory, and a fifo, which is never opened for writing
	sub := filepath.Join(dir, "sub")
	os.Mkdir(sub, 0o700)
	assertRefused(t, "directory", keyNewRun(t, sub), "exists")
	fifo := filepath.Join(dir, "fifo.key")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan keyRun, 1)
	go func() { done <- keyNewRun(t, fifo) }()
	select {
	case r := <-done:
		assertRefused(t, "fifo", r, "exists")
	case <-time.After(gatewaytest.Step):
		t.Fatal("blocked on a fifo")
	}
	names, _ := os.ReadDir(dir)
	if len(names) != 6 {
		t.Errorf("%d entries", len(names))
	}
}

func TestKeyNewWritableParent(t *testing.T) {
	dir := keyDir(t)
	for i, mode := range []os.FileMode{0o720, 0o702, os.ModeSticky | 0o777} {
		sub := filepath.Join(dir, fmt.Sprintf("mode%d", i))
		os.Mkdir(sub, 0o700)
		if err := os.Chmod(sub, mode); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(sub, "k.key")
		assertRefused(t, mode.String(), keyNewRun(t, path), "writable")
		assertAbsent(t, mode.String(), path)
		// through a symlink the parent is its target
		link := filepath.Join(dir, fmt.Sprintf("link%d", i))
		os.Symlink(sub, link)
		assertRefused(t, "link to "+mode.String(), keyNewRun(t, filepath.Join(link, "k.key")), "writable")
		assertAbsent(t, "link to "+mode.String(), path)
	}
	file := filepath.Join(dir, "file")
	os.WriteFile(file, nil, 0o600)
	for name, path := range map[string]string{
		"parent absent":   filepath.Join(dir, "absent", "k.key"),
		"parent a file":   filepath.Join(file, "k.key"),
		"trailing slash":  filepath.Join(dir, "k.key") + "/",
		"parent dangling": filepath.Join(dir, "dangling", "k.key"),
	} {
		if name == "parent dangling" {
			os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, "dangling"))
		}
		assertRefused(t, name, keyNewRun(t, path), "--out")
		assertAbsent(t, name, strings.TrimSuffix(path, "/"))
	}
	assertAbsent(t, "parent dangling", filepath.Join(dir, "nowhere"))
}

func TestKeyNewBadArgs(t *testing.T) {
	assertRefused(t, "stdout", keyNewRun(t, "-"), "stdout")
	assertAbsent(t, "stdout", "-")
	dir := keyDir(t)
	path := filepath.Join(dir, "k.key")
	cfg := gatewaytest.Write(t, spec(1, 8096))
	for _, id := range []string{"", "Consumer", "../a", strings.Repeat("a", 25), gatewaytest.FakeKey("sigillite id key")} {
		for _, args := range [][]string{{"--consumer", id, "--upstream", "upstream"}, {"--consumer", "consumer", "--upstream", id},
			{"--consumer", id, "--upstream", "upstream", "--config", cfg}} {
			r := keyNewRun(t, path, args...)
			assertRefused(t, fmt.Sprintf("%q", args), r, "want an id")
			// a bad id long enough to be a secret is never quoted
			if len(id) >= 8 && strings.Contains(r.errs, id) {
				t.Errorf("%q quoted", id)
			}
			assertAbsent(t, fmt.Sprintf("%q", args), path)
		}
	}
}

func TestKeyNewBadGrant(t *testing.T) {
	dir := keyDir(t)
	path := filepath.Join(dir, "k.key")
	full := spec(1, 8096)
	full.Grants = rotatingGrants(true)
	malformed := filepath.Join(keyDir(t), "malformed.json")
	os.WriteFile(malformed, []byte(`{"upstreams": [`), 0o600)
	for _, c := range []struct {
		name, config, upstream, consumer, want string
	}{
		{"two keys", gatewaytest.Write(t, full), "upstream", "consumer", "holds two keys"},
		{"no upstream", gatewaytest.Write(t, spec(1, 8096)), "other", "consumer", "upstream other: not in the config"},
		{"no grant", gatewaytest.Write(t, spec(1, 8096)), "upstream", "other", "no grant for consumer other"},
		{"config absent", filepath.Join(dir, "absent.json"), "upstream", "consumer", "config file unreadable"},
		{"config malformed", malformed, "upstream", "consumer", "config: not valid json"},
	} {
		assertRefused(t, c.name, keyNewRun(t, path, "--consumer", c.consumer, "--upstream", c.upstream, "--config", c.config), c.want)
		assertAbsent(t, c.name, path)
	}
}

func TestKeyNewUsageErrors(t *testing.T) {
	dir := keyDir(t)
	path := filepath.Join(dir, "k.key")
	cfg := gatewaytest.Write(t, spec(1, 8096))
	for _, args := range [][]string{{"key"}, {"key", "New", "--out", path}, {"Key", "new", "--out", path},
		{"key", "new"}, {"key", "new", "--out"}, {"key", "new", "--out", path, "extra"},
		{"key", "new", "--out", path, "--consumer", "consumer"}, {"key", "new", "--out", path, "--upstream", "upstream"},
		{"key", "new", "--out", path, "--config", cfg},
		{"key", "new", "--out", path, "--consumer", "consumer", "--upstream", "upstream", "--config", ""},
		{"key", "new", "--out", path, "--running", cfg}} {
		code, out, errs := runIn(args...)
		if code != 2 || out != "" || !strings.Contains(errs, "usage") || !strings.Contains(errs, "key new") {
			t.Errorf("%q: %d %q %q", args, code, out, errs)
		}
		assertAbsent(t, fmt.Sprintf("%q", args), path)
	}
}

// a write that fails once the file exists removes it: a child process whose files may hold no byte
func TestKeyNewWriteFailure(t *testing.T) {
	child := func(path string, limit bool) (int, string, string) {
		cmd := exec.Command(os.Args[0], "-test.run=^$")
		cmd.Env = append(os.Environ(), "SIGILLITE_TEST_MAIN=key\nnew\n--out\n"+path)
		if limit {
			cmd.Env = append(cmd.Env, "SIGILLITE_TEST_NO_FILE_BYTES=1")
		}
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		cmd.Run()
		return cmd.ProcessState.ExitCode(), out.String(), errb.String()
	}
	dir := keyDir(t)
	// the same child without the limit writes its key
	path := filepath.Join(dir, "control.key")
	code, out, errs := child(path, false)
	if data, err := os.ReadFile(path); code != 0 || err != nil || !credential.ValidToken(string(data)) || !strings.HasPrefix(out, sha256Hex(string(data))+"\n") {
		t.Fatalf("without the limit: %d %q %q %v", code, out, errs, err)
	}
	os.Remove(path)
	path = filepath.Join(dir, "k.key")
	code, out, errs = child(path, true)
	rec := stderrLine(t, errs)
	if code != 1 || out != "" || rec["event"] != "key_error" || !strings.Contains(fmt.Sprint(rec["error"]), "removed") ||
		hexRun.MatchString(errs) || strings.Contains(errs, logline.Redacted) {
		t.Errorf("%d %q %q", code, out, errs)
	}
	if names, _ := os.ReadDir(dir); len(names) != 0 {
		t.Errorf("left %v", names)
	}
}

func TestKeyNewKeyWorks(t *testing.T) {
	up := gatewaytest.NewUpstream(t)
	dir := keyDir(t)
	s := spec(up.Port(), 8096)
	s.Dir = dir
	path := gatewaytest.Write(t, s)
	keyFile := filepath.Join(keyDir(t), "consumer.upstream.key")
	r := keyNewRun(t, keyFile, append(labels(), "--config", path)...)
	lines := strings.Split(r.out, "\n")
	var entry map[string]any
	if r.code != 0 || len(lines) != 3 || json.Unmarshal([]byte(lines[1]), &entry) != nil {
		t.Fatalf("%d %q %q", r.code, r.out, r.errs)
	}
	file, _ := entry["digest_file"].(string)
	if err := os.WriteFile(file, []byte(lines[0]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	listen := s.Edit
	s.Edit = func(cfg map[string]any) {
		listen(cfg)
		g := cfg["upstreams"].([]any)[0].(map[string]any)["grants"].([]any)[0].(map[string]any)
		g["keys"] = []any{map[string]any{"n": 1, "digest_file": g["digest_file"]}, entry}
		delete(g, "digest_file")
	}
	gatewaytest.Write(t, s)
	inst, err := config.Load(path, config.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	srv := gatewaytest.Start(t, inst, gateway.Options{})
	send := func(key string, status int, label, reason any) {
		t.Helper()
		n := len(srv.Logs())
		if got := gatewaytest.Send(t, srv.Port("upstream"), get(key)); got.Status != status {
			t.Errorf("%d, want %d", got.Status, status)
		}
		logs := srv.WaitLogs(n+1, gatewaytest.Step)
		if len(logs) != n+1 || logs[n]["key"] != label || logs[n]["reason"] != reason {
			t.Errorf("%v", logs[n:])
		}
	}
	send(r.key, 200, "consumer/upstream#2", nil)
	send(consumerKey, 200, "consumer/upstream#1", nil)
	for _, i := range []int{0, 31, 63} {
		b := []byte(r.key)
		if b[i] == '0' {
			b[i] = '1'
		} else {
			b[i] = '0'
		}
		send(string(b), 401, nil, "unknown_token")
	}
	send(strings.ToUpper(r.key), 401, nil, "bad_token")
	send(r.key[:63], 401, nil, "bad_token")
	send(r.key+"0", 401, nil, "bad_token")
	for _, l := range srv.Logs() {
		if w := keyWindows(r.key, fmt.Sprint(l)); len(w) != 0 {
			t.Errorf("a key window in %v", l)
		}
	}
}
