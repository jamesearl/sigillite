package logline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
)

const upstreamKey = "ThrowawayUpstreamKey0123456789ab"

func TestRedactLongRuns(t *testing.T) {
	s := NewScrubber(nil)
	a, b := strings.Repeat, "b"
	cases := [][2]string{
		{"/Sessions/" + a("a", 31), "/Sessions/" + a("a", 31)}, {"/Sessions/" + a("a", 32), "/Sessions/<redacted>"},
		{"/" + a("a", 64), "/<redacted>"}, {"/" + a("a", 31) + "-" + a(b, 31), "/" + a("a", 31) + "-" + a(b, 31)},
		{"/" + a("a", 31) + "_" + a(b, 32), "/" + a("a", 31) + "_<redacted>"},
		{"/x/" + a("A1", 16) + "/y/" + a("9", 40), "/x/<redacted>/y/<redacted>"},
		{"//" + a("a", 40) + "\x01", "//<redacted>\\x01"},
	}
	for _, c := range cases {
		if got := s.Path(c[0]); got != c[1] {
			t.Errorf("%q: %q", c[0], got)
		}
	}
}

func TestEscapeControlBytes(t *testing.T) {
	s := NewScrubber(nil)
	got := s.Path("/Sessions\x1b[2J\x07\x00\x7f\x80\\\"}{\"x\":1")
	if want := "/Sessions\\x1b[2J\\x07\\x00\\x7f\\x80\\x5c\"}{\"x\":1"; got != want {
		t.Errorf("%q", got)
	}
}

func TestPathCap(t *testing.T) {
	s := NewScrubber(nil)
	if got := s.Path("/" + strings.Repeat("a-", 1000) + "\x01"); len(got) != 256 {
		t.Errorf("%d", len(got))
	}
	if got := s.Path(strings.Repeat("\x01", 100)); len(got) != 256 {
		t.Errorf("escapes count toward the cap: %d", len(got))
	}
}

func TestQueryNames(t *testing.T) {
	s := NewScrubber(nil)
	cases := [][2]string{{"a", "a"}, {"showHiddenItems", "showHiddenItems"}, {strings.Repeat("x", 31), strings.Repeat("x", 31)},
		{strings.Repeat("x", 32), Redacted}, {"a_b", "a_b"}, {"A9_", "A9_"}, {"_a", Redacted}, {"9a", Redacted},
		{"a-b", Redacted}, {"a.b", Redacted}, {"", Redacted}, {"a:b", Redacted}, {"a" + strings.Repeat("_", 30), "a" + strings.Repeat("_", 30)},
		{"a" + strings.Repeat("_", 31), Redacted}, {"\xe9", Redacted}}
	for _, c := range cases {
		if got := s.Names([]string{c[0], "ok"}); len(got) != 2 || got[0] != c[1] || got[1] != "ok" {
			t.Errorf("%q: %q", c[0], got)
		}
	}
	if s.Names(nil) != nil {
		t.Error("nil names should stay nil")
	}
}

func TestRedactKeyWindows(t *testing.T) {
	s := NewScrubber([]string{upstreamKey, "qbt_ABCDEFGHJKLMNPQRSTUVWXYZab"})
	mid := upstreamKey[10:18]
	cases := [][2]string{
		{"/x/" + mid, "/x/<redacted>"}, {"/x/" + upstreamKey[10:17], "/x/" + upstreamKey[10:17]},
		{"/x/" + upstreamKey[:12] + "-tail", "/x/<redacted>-tail"}, {"/a/qbt_ABCD/b", "/a/<redacted>/b"},
		{"/a/qbt_ABC/b", "/a/qbt_ABC/b"}, {"/a/" + upstreamKey[24:32] + "_" + upstreamKey[0:8], "/a/<redacted>_<redacted>"},
		{"/a/" + upstreamKey, "/a/<redacted>"}, {"/a/VWXYZab-x", "/a/VWXYZab-x"},
	}
	for _, c := range cases {
		if got := s.Path(c[0]); got != c[1] {
			t.Errorf("%q: %q", c[0], got)
		}
	}
	if got := s.Names([]string{upstreamKey[3:13], "short"}); got[0] != Redacted || got[1] != "short" {
		t.Errorf("names %q", got)
	}
	if got := s.Text("deny:GET /" + mid); got != "deny:GET /<redacted>" {
		t.Errorf("text %q", got)
	}
}

func TestRecordEncoding(t *testing.T) {
	s := NewScrubber([]string{upstreamKey})
	var buf bytes.Buffer
	l := NewLogger(&buf, s)
	method := "GET"
	r := New()
	r.Str("ts", "2030-11-26T00:00:00.000Z").Null("consumer").StrPtr("method", &method).StrPtr("other", nil)
	r.Path("path", "/Sessions\"x").Names("query_keys", []string{"a", "_b"}).Names("none", nil)
	r.Int("status", 200).IntPtr("upstream_status", nil).Ms("ms", 12).Ms("ms2", 12.34).Str("reason", upstreamKey[:9])
	r.Strs("consumers", []string{"consumer-a", upstreamKey[1:9]}).Strs("expired", []string{})
	l.Write(r)
	want := `{"ts":"2030-11-26T00:00:00.000Z","consumer":null,"method":"GET","other":null,"path":"/Sessions\"x",` +
		`"query_keys":["a","<redacted>"],"none":null,"status":200,"upstream_status":null,"ms":12.0,"ms2":12.3,` +
		`"reason":"<redacted>","consumers":["consumer-a","<redacted>"],"expired":[]}` + "\n"
	if buf.String() != want {
		t.Errorf("\n got %s\nwant %s", buf.String(), want)
	}
}

func TestPrintableLines(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf, NewScrubber(nil))
	r := New().Path("path", "\n{\"injected\":1}\r\n\x00\xff\u2028").Str("event", "x\ny")
	l.Write(r)
	out := buf.String()
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("%q", out)
	}
	for i := 0; i < len(out)-1; i++ {
		if out[i] < 0x20 || out[i] > 0x7e {
			t.Fatalf("byte %#x in %q", out[i], out)
		}
	}
}

func TestConcurrentWrites(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf, NewScrubber(nil))
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.Write(New().Str("event", strings.Repeat("x", 3000)))
		}()
	}
	wg.Wait()
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 50 {
		t.Errorf("%d lines", len(lines))
	}
	for _, ln := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			t.Fatal(err)
		}
	}
}

// counts are an object of names to integers: names sorted, scrubbed as text, merged when scrubbing makes two
// of them one, and an empty object when there are none
func TestCountsEncoding(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf, NewScrubber([]string{upstreamKey}))
	long := strings.Repeat("a", 32)
	l.Write(New().Counts("c", map[string]int{"quiet_close": 2, "credential_form:X": 1, "no_token": 17, "q\"x\x01": 1,
		"x:" + long: 3, "x:" + strings.Repeat("b", 40): 4, "k:" + upstreamKey[4:12]: 5}).Counts("none", map[string]int{}).Counts("nil", nil))
	want := `{"c":{"credential_form:X":1,"k:<redacted>":5,"no_token":17,"q\"x\\x01":1,"quiet_close":2,"x:<redacted>":7},"none":{},"nil":{}}` + "\n"
	if buf.String() != want {
		t.Errorf("%s want %s", buf.String(), want)
	}
}

func FuzzScrub(f *testing.F) {
	f.Add("/Sessions/"+strings.Repeat("a", 40), upstreamKey)
	f.Add("\x00\\\"", "qbt_ABCDEFGHJKLMNPQRSTUVWXYZab")
	f.Fuzz(func(t *testing.T, text, k string) {
		if len(k) < 16 {
			return
		}
		s := NewScrubber([]string{k})
		var line bytes.Buffer
		counts := map[string]int{}
		counts[text]++
		counts[text+"x"] += 2
		counts[k] += 3
		NewLogger(&line, s).Write(New().Counts("c", counts))
		var m map[string]map[string]int
		if err := json.Unmarshal(line.Bytes(), &m); err != nil || len(m["c"]) < 1 || len(m["c"]) > 3 {
			t.Fatalf("%q: %v", line.String(), err)
		}
		total := 0
		for _, n := range m["c"] {
			total += n
		}
		if total != 6 || strings.Count(line.String(), "\n") != 1 {
			t.Fatalf("%q", line.String())
		}
		for _, out := range []string{s.Path(text), s.Text(text)} {
			for i := 0; i < len(out); i++ {
				if out[i] < 0x20 || out[i] > 0x7e {
					t.Fatalf("byte %#x", out[i])
				}
			}
		}
		// no 8 bytes of the key survive outside a redaction in a field that needed no escapes
		full := s.Text(text)
		if !strings.Contains(full, "\\x") {
			kept := strings.ReplaceAll(full, Redacted, "\x00")
			for i := 0; i+8 <= len(k); i++ {
				w := k[i : i+8]
				if isPrintableWindow(w) && strings.Contains(kept, w) {
					t.Fatalf("window %q survived in %q", w, full)
				}
			}
		}
	})
}

func isPrintableWindow(w string) bool {
	for i := 0; i < len(w); i++ {
		if w[i] < 0x20 || w[i] > 0x7e || w[i] == '\\' {
			return false
		}
	}
	return true
}

func TestScrubberAdd(t *testing.T) {
	const old, added = "ThrowawayOldUpstreamKey012345678", "ThrowawayNewUpstreamKey987654321"
	s := NewScrubber([]string{old})
	if got := s.Text("/x/" + added[3:11]); got != "/x/"+added[3:11] {
		t.Fatalf("an unknown key was redacted: %q", got)
	}
	s.Add([]string{added})
	for _, k := range []string{old, added} {
		for i := 0; i+8 <= len(k); i++ {
			if got := s.Text("/x/" + k[i:i+8]); got != "/x/"+Redacted {
				t.Errorf("%q: %q", k[i:i+8], got)
			}
		}
	}
	if got := s.Text("/x/" + added[3:10]); got != "/x/"+added[3:10] {
		t.Errorf("7 bytes redacted: %q", got)
	}
}

func TestScrubberAddRace(t *testing.T) {
	s := NewScrubber(nil)
	l := NewLogger(io.Discard, s)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			s.Add([]string{fmt.Sprintf("Racing-Key-%06d-Throwaway", i)})
		}
	}()
	for i := 0; i < 200; i++ {
		l.Write(New().Str("a", "y-000001-S").Path("p", "/x").Names("q", []string{"a"}))
	}
	<-done
	// the probe is no 32-run, so only the added key's window can redact it
	if got := NewScrubber(nil).Text("/y-000199-S"); got != "/y-000199-S" {
		t.Fatalf("the probe is redacted without the key: %q", got)
	}
	if got := s.Text("/y-000199-S"); !strings.Contains(got, Redacted) {
		t.Errorf("%q", got)
	}
}
