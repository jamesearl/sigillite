package upstream

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

const mib = 1 << 20

// fake answers each connection with handle after reading the request head; it keeps the heads it read.
type fake struct {
	ln    net.Listener
	mu    sync.Mutex
	heads [][]byte
	wg    sync.WaitGroup
}

func newFake(t *testing.T, handle func(c net.Conn)) *fake {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fake{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.wg.Add(1)
			go func() {
				defer f.wg.Done()
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				r := bufio.NewReader(c)
				var head []byte
				for {
					line, err := r.ReadBytes('\n')
					head = append(head, line...)
					if err != nil || string(line) == "\r\n" {
						break
					}
				}
				f.mu.Lock()
				f.heads = append(f.heads, head)
				f.mu.Unlock()
				handle(c)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); f.wg.Wait() })
	return f
}

func (f *fake) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

func (f *fake) received() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.heads...)
}

func reply(status int, body []byte, headers ...string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.1 %d X\r\n", status)
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n", len(body))
	b.Write(body)
	return b.Bytes()
}

func chunked(body []byte, size int) []byte {
	var b bytes.Buffer
	b.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
	for i := 0; i < len(body); i += size {
		part := body[i:min(i+size, len(body))]
		fmt.Fprintf(&b, "%x\r\n", len(part))
		b.Write(part)
		b.WriteString("\r\n")
	}
	b.WriteString("0\r\n\r\n")
	return b.Bytes()
}

func sends(data []byte) func(net.Conn) {
	return func(c net.Conn) { c.Write(data) }
}

func do(t *testing.T, f *fake, timeout time.Duration) (*Response, *Error) {
	t.Helper()
	return Do(Request{Method: "GET", Host: "127.0.0.1", Port: f.port(), Path: "/Sessions", Timeout: timeout, MaxBody: mib,
		Header: [][2]string{{"Host", "upstream.test:1"}, {"Authorization", "Example Token=\"K\""}, {"Accept", "*/*"},
			{"Accept-Encoding", "identity"}, {"Connection", "close"}}})
}

func assertFail(t *testing.T, e *Error, status int, reason string, upstream int) {
	t.Helper()
	if e == nil || e.Status != status || e.Reason != reason || e.UpstreamStatus != upstream {
		t.Errorf("got %+v, want %d %s %d", e, status, reason, upstream)
	}
}

func TestPostBody(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	want := "POST /graph?v=1 HTTP/1.1\r\nHost: upstream.test:1\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n" +
		`{"query":"{x}"}`
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		var data []byte
		buf := make([]byte, 4096)
		for len(data) < len(want) {
			n, err := c.Read(buf)
			data = append(data, buf[:n]...)
			if err != nil {
				break
			}
		}
		c.Write(reply(200, []byte(`{"data":{}}`), "Content-Type: application/json"))
		got <- data
	}()
	resp, e := Do(Request{Method: "POST", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Path: "/graph", Query: "v=1",
		Timeout: 2 * time.Second, MaxBody: mib, Header: [][2]string{{"Host", "upstream.test:1"}, {"Content-Type", "application/json"}},
		Body: []byte(`{"query":"{x}"}`)})
	if e != nil || resp.Status != 200 || string(resp.Body) != `{"data":{}}` {
		t.Fatalf("%+v %+v", resp, e)
	}
	if data := <-got; string(data) != want {
		t.Errorf("%q", data)
	}
}

func TestQueryInRequestLine(t *testing.T) {
	f := newFake(t, sends(reply(200, []byte("[]"))))
	for _, q := range []string{"apikey=K%26x", ""} {
		if _, e := Do(Request{Method: "GET", Host: "127.0.0.1", Port: f.port(), Path: "/Sessions", Query: q, Timeout: time.Second, MaxBody: mib,
			Header: [][2]string{{"Host", "upstream.test:1"}}}); e != nil {
			t.Fatal(e)
		}
	}
	got := f.received()
	if len(got) != 2 || string(got[0]) != "GET /Sessions?apikey=K%26x HTTP/1.1\r\nHost: upstream.test:1\r\n\r\n" ||
		string(got[1]) != "GET /Sessions HTTP/1.1\r\nHost: upstream.test:1\r\n\r\n" {
		t.Errorf("%q", got)
	}
}

func TestOKBody(t *testing.T) {
	body := []byte("[{\"UserName\":\"\xc3\xa9l\xc3\xa8ve\"}]\x00\xff")
	f := newFake(t, sends(reply(200, body, "Content-Type: application/json; charset=utf-8", "Set-Cookie: a=b")))
	r, e := do(t, f, time.Second)
	if e != nil || r.Status != 200 || !bytes.Equal(r.Body, body) || r.ContentType != "application/json; charset=utf-8" || !r.HasContentType {
		t.Fatalf("%+v %+v", r, e)
	}
}

func TestContentTypeValues(t *testing.T) {
	f := newFake(t, sends(reply(200, nil, "Content-Type: a", "Content-Type: b")))
	if r, e := do(t, f, time.Second); e != nil || r.ContentType != "a, b" {
		t.Errorf("%+v %+v", r, e)
	}
	f = newFake(t, sends(reply(200, nil)))
	if r, e := do(t, f, time.Second); e != nil || r.HasContentType {
		t.Errorf("%+v %+v", r, e)
	}
}

func TestOther2xx(t *testing.T) {
	for _, status := range []int{201, 203, 206, 299} {
		f := newFake(t, sends(reply(status, []byte("x"))))
		if r, e := do(t, f, time.Second); e != nil || r.Status != status {
			t.Errorf("%d: %+v %+v", status, r, e)
		}
	}
	f := newFake(t, sends([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\nhello")))
	if r, e := do(t, f, time.Second); e != nil || r.Status != 204 || len(r.Body) != 0 {
		t.Errorf("204 with a length: %+v %+v", r, e)
	}
}

func TestUpstreamStatuses(t *testing.T) {
	for _, c := range []struct {
		reply  []byte
		reason string
		status int
	}{
		{reply(401, []byte("no")), "upstream_auth", 401}, {reply(403, []byte("no")), "upstream_auth", 403},
		{reply(302, nil, "Location: http://elsewhere/"), "upstream_status", 302},
		{reply(500, []byte("SECRET")), "upstream_status", 500}, {reply(404, []byte("SECRET")), "upstream_status", 404},
		{reply(101, nil, "Upgrade: websocket"), "upstream_status", 101}, {reply(103, nil), "upstream_status", 103},
		{reply(199, nil), "upstream_status", 199}, {reply(300, nil), "upstream_status", 300},
		{[]byte("HTTP/1.1 401 X\r\nContent-Length: x\r\n\r\n"), "upstream_auth", 401},
	} {
		f := newFake(t, sends(c.reply))
		_, e := do(t, f, time.Second)
		assertFail(t, e, 502, c.reason, c.status)
		if n := len(f.received()); n != 1 {
			t.Errorf("%d requests", n)
		}
	}
}

// the request asks for identity: a 2xx in any other content coding, a coding list holding one, or a value that is
// no coding is refused before its body is read, a 204 too; a refused status keeps its own reason
func TestRefuseContentEncoding(t *testing.T) {
	for _, hs := range [][]string{{"Content-Encoding: gzip"}, {"Content-Encoding: br"}, {"Content-Encoding: deflate"},
		{"Content-Encoding: GZIP"}, {"content-encoding: gzip"}, {"CONTENT-ENCODING: x-gzip"}, {"Content-Encoding: identity, gzip"},
		{"Content-Encoding: gzip, identity"}, {"Content-Encoding: identity", "Content-Encoding: gzip"},
		{"Content-Encoding: gzip", "Content-Encoding: identity"}, {"Content-Encoding: "}, {"Content-Encoding: ,"},
		{"Content-Encoding: identity,"}, {"Content-Encoding: ,identity"}, {"Content-Encoding: identity,,identity"},
		{"Content-Encoding: x-identity"}, {"Content-Encoding: identityx"}, {"Content-Encoding: identity;q=1"},
		{"Content-Encoding: \"identity\""}, {"Content-Encoding: identity identity"}, {"Content-Encoding: identit"},
		{"Content-Encoding: identity", "Content-Encoding: "}} {
		f := newFake(t, sends(reply(200, []byte("{}"), append([]string{"Content-Type: application/json"}, hs...)...)))
		_, e := do(t, f, time.Second)
		if e == nil || e.Status != 502 || e.Reason != "upstream_encoding" || e.UpstreamStatus != 200 {
			t.Errorf("%q: %+v", hs, e)
		}
	}
	f := newFake(t, sends([]byte("HTTP/1.1 204 No Content\r\nContent-Encoding: gzip\r\n\r\n")))
	_, e := do(t, f, time.Second)
	assertFail(t, e, 502, "upstream_encoding", 204)
	f = newFake(t, sends([]byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"+
		strings.Repeat("x", 100))))
	_, e = do(t, f, time.Second)
	assertFail(t, e, 502, "upstream_encoding", 200)
	for status, reason := range map[int]string{401: "upstream_auth", 403: "upstream_auth", 500: "upstream_status", 302: "upstream_status"} {
		f := newFake(t, sends(reply(status, []byte("x"), "Content-Encoding: gzip")))
		_, e := do(t, f, time.Second)
		assertFail(t, e, 502, reason, status)
	}
}

func TestIdentityContentEncoding(t *testing.T) {
	for _, hs := range [][]string{nil, {"Content-Encoding: identity"}, {"Content-Encoding: IDENTITY"}, {"content-encoding: Identity"},
		{"Content-Encoding:identity"}, {"Content-Encoding: identity \t"}, {"Content-Encoding: identity, identity"},
		{"Content-Encoding: identity ,\tidentity"}, {"Content-Encoding: identity", "Content-Encoding: identity"},
		{"Content-Transfer-Encoding: gzip"}, {"X-Content-Encoding: gzip"}} {
		f := newFake(t, sends(reply(200, []byte("{}"), append([]string{"Content-Type: application/json"}, hs...)...)))
		r, e := do(t, f, time.Second)
		if e != nil || string(r.Body) != "{}" {
			t.Errorf("%q: %+v %+v", hs, r, e)
		}
	}
}

func TestMalformedReplies(t *testing.T) {
	for _, r := range []string{"garbage\r\n\r\n", "HTTP/1.1 abc OK\r\n\r\n", "", "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab", "HTTP/2.0 200 OK\r\n\r\n", "HTTP/1.1 20 OK\r\n\r\n",
		"HTTP/1.1 2000 OK\r\n\r\n", "HTTP/1.1  200 OK\r\n\r\n", "http/1.1 200 OK\r\n\r\n", "HTTP/1.1 200 OK\r\nX: a\r\n folded\r\n\r\n",
		"HTTP/1.1 200 OK\r\nnocolon\r\n\r\n", "HTTP/1.1 200 OK\r\n: v\r\n\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nx",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + strings.Repeat("f", 17) + "\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n", "HTTP/1.1 200 OK\r\nX: a\rb\r\n\r\n",
		"HTTP/1.1 200 OK"} {
		f := newFake(t, sends([]byte(r)))
		_, e := do(t, f, time.Second)
		if e == nil || e.Status != 502 || e.Reason != "upstream_error" {
			t.Errorf("%q: %+v", r[:min(len(r), 50)], e)
		}
	}
}

func TestLenientReplies(t *testing.T) {
	for _, r := range []string{"HTTP/1.1 200 OK\nContent-Length: 2\n\nok", "HTTP/1.0 200\r\nContent-Length: 2\r\n\r\nok",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;x=y\r\nok\r\n0\r\nTrailer: z\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n2\nok\n0\n\n", "HTTP/1.1 200 OK\r\nX:\r\nContent-Length: 2\r\n\r\nok",
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"} {
		f := newFake(t, sends([]byte(r)))
		if resp, e := do(t, f, time.Second); e != nil || string(resp.Body) != "ok" {
			t.Errorf("%q: %+v %+v", r, resp, e)
		}
	}
}

// 99 field lines and the blank line fill the 100-line budget
func TestReplyHeaderLineLimit(t *testing.T) {
	pad := strings.Repeat("X: y\r\n", 98)
	f := newFake(t, sends([]byte("HTTP/1.1 200 OK\r\n"+pad+"Content-Length: 2\r\n\r\nok")))
	if r, e := do(t, f, time.Second); e != nil || string(r.Body) != "ok" {
		t.Errorf("99 field lines: %+v %+v", r, e)
	}
	f = newFake(t, sends([]byte("HTTP/1.1 200 OK\r\n"+pad+"X: y\r\nContent-Length: 2\r\n\r\nok")))
	_, e := do(t, f, time.Second)
	assertFail(t, e, 502, "upstream_error", 0)
}

func TestReplyHeadByteBudget(t *testing.T) {
	status := "HTTP/1.1 200 OK\r\n"
	tail := "Content-Length: 2\r\n\r\n"
	fill := func(n int) string {
		return "X: " + strings.Repeat("a", n-len(status)-len(tail)-len("X: \r\n")) + "\r\n"
	}
	f := newFake(t, sends([]byte(status+fill(64<<10)+tail+"ok")))
	if r, e := do(t, f, time.Second); e != nil || string(r.Body) != "ok" {
		t.Errorf("a head of 64 KiB: %+v %+v", r, e)
	}
	f = newFake(t, sends([]byte(status+fill(64<<10+1)+tail+"ok")))
	_, e := do(t, f, time.Second)
	assertFail(t, e, 502, "upstream_error", 0)
}

func TestInterimReplyLimit(t *testing.T) {
	interim := func(n int) []byte {
		return append([]byte("HTTP/1.1 100 Continue\r\nX: y\r\n\r\n"+strings.Repeat("HTTP/1.1 100 Continue\r\n\r\n", n-1)), reply(200, []byte("ok"))...)
	}
	f := newFake(t, sends(interim(10)))
	if r, e := do(t, f, time.Second); e != nil || string(r.Body) != "ok" {
		t.Errorf("ten: %+v %+v", r, e)
	}
	f = newFake(t, sends(interim(11)))
	_, e := do(t, f, time.Second)
	assertFail(t, e, 502, "upstream_error", 0)
}

func TestContentLengthForms(t *testing.T) {
	for _, c := range []struct {
		reply  string
		reason string
	}{
		{"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nabc", "upstream_error"},
		{"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc", "upstream_error"},
		{"HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc", "upstream_error"},
		{"HTTP/1.1 200 OK\r\nContent-Length: \xb3\r\n\r\nabc", "upstream_error"},
		{"HTTP/1.1 200 OK\r\nContent-Length: 3 \r\n\r\nabc", "upstream_error"},
		{"HTTP/1.1 200 OK\r\nContent-Length: 12345678901234567890\r\n\r\nabc", "upstream_error"},
		{"HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\nabc", "upstream_error"},
		{"HTTP/1.1 200 OK\r\nContent-Length: 3, 3\r\n\r\nabc", "upstream_error"},
		{"HTTP/1.1 200 OK\r\nContent-Length: 9999999999999999999\r\n\r\nshort", "upstream_error"},
		{"HTTP/1.1 200 OK\r\nContent-Length: 9999999999999999999\r\n\r\n" + strings.Repeat("x", mib+1), "upstream_too_large"},
		{"HTTP/1.1 200 OK\r\nContent-Length: 0x3\r\n\r\nabc", "upstream_error"},
	} {
		f := newFake(t, sends([]byte(c.reply)))
		_, e := do(t, f, 2*time.Second)
		assertFail(t, e, 502, c.reason, 200)
	}
	f := newFake(t, sends([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0003\r\n\r\nabc")))
	if r, e := do(t, f, time.Second); e != nil || string(r.Body) != "abc" {
		t.Errorf("leading zeros: %+v %+v", r, e)
	}
}

func TestChunkedForms(t *testing.T) {
	trailers := func(n int) string {
		return "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n" + strings.Repeat("T: v\r\n", n) + "\r\n"
	}
	for _, r := range []string{trailers(99), "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0000000000000002\r\nok\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\no\r\n1\r\nk\r\n0\r\n\r\n"} {
		f := newFake(t, sends([]byte(r)))
		if resp, e := do(t, f, time.Second); e != nil || string(resp.Body) != "ok" {
			t.Errorf("%q: %+v %+v", r[len(r)-20:], resp, e)
		}
	}
	for _, r := range []string{trailers(100), "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 2\r\nok\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-2\r\nok\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8000000000000000\r\nok\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7fffffffffffffff\r\nok\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n;x\r\nok\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nokX\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"} {
		f := newFake(t, sends([]byte(r)))
		_, e := do(t, f, time.Second)
		if e == nil || e.Status != 502 || e.Reason != "upstream_error" {
			t.Errorf("%q: %+v", r[48:min(len(r), 80)], e)
		}
	}
}

func TestUpstreamReset(t *testing.T) {
	for _, partial := range []string{"", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"} {
		f := newFake(t, func(c net.Conn) {
			c.Write([]byte(partial))
			time.Sleep(50 * time.Millisecond)
			c.(*net.TCPConn).SetLinger(0)
			c.Close()
		})
		started := time.Now()
		_, e := do(t, f, 2*time.Second)
		if e == nil || e.Status != 502 || e.Reason != "upstream_error" || time.Since(started) > time.Second {
			t.Errorf("%q: %+v after %v", partial, e, time.Since(started))
		}
	}
}

func TestStalledBodyToEOF(t *testing.T) {
	f := newFake(t, func(c net.Conn) {
		c.Write([]byte("HTTP/1.0 200 OK\r\n\r\nabc"))
		time.Sleep(time.Second)
	})
	started := time.Now()
	_, e := do(t, f, 300*time.Millisecond)
	assertFail(t, e, 504, "upstream_timeout", 0)
	if el := time.Since(started); el > 700*time.Millisecond {
		t.Errorf("took %v", el)
	}
}

func TestConnectionRefused(t *testing.T) {
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	_, e := Do(Request{Method: "GET", Host: "127.0.0.1", Port: port, Path: "/", Timeout: time.Second, MaxBody: mib})
	assertFail(t, e, 502, "upstream_error", 0)
}

func TestTimeouts(t *testing.T) {
	slow := newFake(t, func(c net.Conn) { time.Sleep(700 * time.Millisecond); c.Write(reply(200, nil)) })
	_, e := do(t, slow, 300*time.Millisecond)
	assertFail(t, e, 504, "upstream_timeout", 0)
	if _, e := do(t, slow, 2*time.Second); e != nil {
		t.Errorf("inside the timeout: %+v", e)
	}
	stall := newFake(t, func(c net.Conn) {
		c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"))
		time.Sleep(700 * time.Millisecond)
		c.Write([]byte("defghij"))
	})
	_, e = do(t, stall, 300*time.Millisecond)
	assertFail(t, e, 504, "upstream_timeout", 0)
	drip := newFake(t, func(c net.Conn) {
		c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n"))
		for i := 0; i < 20; i++ {
			time.Sleep(50 * time.Millisecond)
			if _, err := c.Write([]byte("x")); err != nil {
				return
			}
		}
	})
	started := time.Now()
	_, e = do(t, drip, 300*time.Millisecond)
	assertFail(t, e, 504, "upstream_timeout", 0)
	if el := time.Since(started); el > 600*time.Millisecond {
		t.Errorf("a dripped body held the request %v: the timeout covers the whole exchange", el)
	}
}

func TestBodySizeLimit(t *testing.T) {
	body := bytes.Repeat([]byte("x"), mib)
	for _, r := range [][]byte{reply(200, body), chunked(body, 65536), append([]byte("HTTP/1.0 200 OK\r\n\r\n"), body...)} {
		f := newFake(t, sends(r))
		if resp, e := do(t, f, 2*time.Second); e != nil || len(resp.Body) != mib {
			t.Errorf("at the cap: %+v", e)
		}
	}
	over := append(body, 'x')
	for _, r := range [][]byte{reply(200, over), chunked(over, 65536), append([]byte("HTTP/1.0 200 OK\r\n\r\n"), over...)} {
		f := newFake(t, sends(r))
		_, e := do(t, f, 2*time.Second)
		assertFail(t, e, 502, "upstream_too_large", 200)
	}
}

func TestBodyWithoutLengthCap(t *testing.T) {
	done := make(chan struct{})
	sent := make(chan int, 1)
	f := newFake(t, func(c net.Conn) {
		c.(*net.TCPConn).SetWriteBuffer(65536)
		total := 0
		c.Write([]byte("HTTP/1.0 200 OK\r\n\r\n"))
		chunk := bytes.Repeat([]byte("x"), 65536)
		for total < 16*mib {
			n, err := c.Write(chunk)
			total += n
			if err != nil {
				break
			}
		}
		sent <- total
		<-done
	})
	defer close(done)
	started := time.Now()
	_, e := do(t, f, 3*time.Second)
	assertFail(t, e, 502, "upstream_too_large", 200)
	if el := time.Since(started); el > time.Second {
		t.Errorf("took %v", el)
	}
	select {
	case n := <-sent:
		if n < mib || n > 12*mib {
			t.Errorf("upstream got %d bytes out", n)
		}
	case <-time.After(5 * time.Second):
		t.Error("upstream never stopped writing")
	}
}

func TestReadResponse(t *testing.T) {
	r, e := ReadResponse(bufio.NewReader(bytes.NewReader([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA"))), mib)
	if e != nil || string(r.Body) != "ok" {
		t.Fatalf("%+v %+v", r, e)
	}
}

func FuzzReadResponse(f *testing.F) {
	for _, s := range []string{"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", string(chunked([]byte("hello world"), 3)),
		"HTTP/1.0 200 OK\r\n\r\nbody", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 X\r\n\r\n", "HTTP/1.1 401 X\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;a\r\nx\r\n0\r\nT: v\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nok",
		"HTTP/1.1 200 OK\r\nContent-Encoding: identity, Identity\r\nContent-Length: 2\r\n\r\nok"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, e := ReadResponse(bufio.NewReader(bytes.NewReader(data)), 64)
		if e != nil {
			if e.Status != 502 && e.Status != 504 {
				t.Fatalf("%+v", e)
			}
			return
		}
		if r.Status < 200 || r.Status > 299 || len(r.Body) > 64 {
			t.Fatalf("%+v", r)
		}
		if coding := encodingOf(data); coding != "" {
			t.Fatalf("passed with Content-Encoding %q", coding)
		}
	})
}

// encodingOf is the first Content-Encoding value of data's first head, read line by line, that holds anything
// but identity; "" when there is none or the first head is an interim reply
func encodingOf(data []byte) string {
	lines := strings.Split(string(data), "\n")
	if f := strings.Fields(lines[0]); len(f) < 2 || strings.HasPrefix(f[1], "1") {
		return ""
	}
	for _, l := range lines[1:] {
		l = strings.TrimSuffix(l, "\r")
		if l == "" {
			return ""
		}
		name, value, ok := strings.Cut(l, ":")
		if !ok || !strings.EqualFold(name, "Content-Encoding") {
			continue
		}
		for _, c := range strings.Split(value, ",") {
			if !strings.EqualFold(strings.Trim(c, " \t"), "identity") {
				return value
			}
		}
	}
	return ""
}
