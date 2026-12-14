package body

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

// fields is a head's fields by name, without case, as httphead.Head.Values returns them
func fields(pairs ...string) func(string) []string {
	return func(name string) []string {
		var out []string
		for i := 0; i < len(pairs); i += 2 {
			if strings.EqualFold(pairs[i], name) {
				out = append(out, pairs[i+1])
			}
		}
		return out
	}
}

func TestPresent(t *testing.T) {
	for _, c := range []struct {
		pairs []string
		want  bool
	}{
		{nil, false}, {[]string{"Content-Length", "0"}, false}, {[]string{"content-length", "0"}, false},
		{[]string{"Content-Length", "1"}, true}, {[]string{"Content-Length", "00"}, true}, {[]string{"Content-Length", "0 "}, true},
		{[]string{"Content-Length", "0", "Content-Length", "0"}, true}, {[]string{"Transfer-Encoding", "chunked"}, true},
		{[]string{"Transfer-Encoding", ""}, true}, {[]string{"Content-Length", "0", "Transfer-Encoding", "identity"}, true},
		{[]string{"X-Content-Length", "5"}, false},
	} {
		if got := Present(fields(c.pairs...)); got != c.want {
			t.Errorf("%q: %v", c.pairs, got)
		}
	}
}

func TestFramingLengths(t *testing.T) {
	for _, v := range []string{"1", "9", "10", "99", "100", "1000", "4096", "8191", "8192"} {
		n, f := Framing(fields("Content-Length", v))
		if f != nil || strconv.Itoa(n) != v {
			t.Errorf("%q: %d %+v", v, n, f)
		}
	}
}

func TestFramingRefusals(t *testing.T) {
	for _, c := range []struct {
		pairs  []string
		status int
		reason string
	}{
		{nil, 400, ReasonLength},
		{[]string{"Content-Length", "0"}, 400, ReasonLength},
		{[]string{"Content-Length", "00"}, 400, ReasonLength},
		{[]string{"Content-Length", "05"}, 400, ReasonLength},
		{[]string{"Content-Length", "0008192"}, 400, ReasonLength},
		{[]string{"Content-Length", "-1"}, 400, ReasonLength},
		{[]string{"Content-Length", "-0"}, 400, ReasonLength},
		{[]string{"Content-Length", "+5"}, 400, ReasonLength},
		{[]string{"Content-Length", ""}, 400, ReasonLength},
		{[]string{"Content-Length", " 5"}, 400, ReasonLength},
		{[]string{"Content-Length", "5 "}, 400, ReasonLength},
		{[]string{"Content-Length", "5\t"}, 400, ReasonLength},
		{[]string{"Content-Length", "5,5"}, 400, ReasonLength},
		{[]string{"Content-Length", "0x10"}, 400, ReasonLength},
		{[]string{"Content-Length", "1e3"}, 400, ReasonLength},
		{[]string{"Content-Length", "5.0"}, 400, ReasonLength},
		{[]string{"Content-Length", "٥"}, 400, ReasonLength},
		{[]string{"Content-Length", "8193"}, 400, ReasonTooLarge},
		{[]string{"Content-Length", "9999"}, 400, ReasonTooLarge},
		{[]string{"Content-Length", "10000"}, 400, ReasonTooLarge},
		{[]string{"Content-Length", "18446744073709551616"}, 400, ReasonTooLarge},
		{[]string{"Content-Length", strings.Repeat("9", 400)}, 400, ReasonTooLarge},
		{[]string{"Content-Length", "5", "Content-Length", "5"}, 400, ReasonFraming},
		{[]string{"Content-Length", "5", "content-length", "6"}, 400, ReasonFraming},
		{[]string{"Transfer-Encoding", "chunked"}, 400, ReasonFraming},
		{[]string{"Content-Length", "5", "Transfer-Encoding", "chunked"}, 400, ReasonFraming},
		{[]string{"Transfer-Encoding", "chunked", "Content-Length", "5"}, 400, ReasonFraming},
		{[]string{"Content-Length", "5", "Transfer-Encoding", ""}, 400, ReasonFraming},
		{[]string{"Content-Length", "5", "Transfer-Encoding", "identity"}, 400, ReasonFraming},
		{[]string{"Content-Length", "5", "Expect", "100-continue"}, 417, ReasonExpect},
		{[]string{"Content-Length", "5", "Expect", ""}, 417, ReasonExpect},
		{[]string{"Content-Length", "5", "expect", "100-Continue"}, 417, ReasonExpect},
		// the framing faults come first, an expectation after them
		{[]string{"Content-Length", "0", "Expect", "100-continue"}, 400, ReasonLength},
		{[]string{"Transfer-Encoding", "chunked", "Expect", "100-continue"}, 400, ReasonFraming},
	} {
		n, f := Framing(fields(c.pairs...))
		if f == nil || f.Status != c.status || f.Reason != c.reason || n != 0 {
			t.Errorf("%q: %d %+v, want %d %s", c.pairs, n, f, c.status, c.reason)
		}
	}
}

// a source that hands out its bytes in the given chunk sizes and then ends with end, counting what it gave
type source struct {
	data   []byte
	chunks []int
	end    error
	given  int
}

func (s *source) Read(p []byte) (int, error) {
	if s.given == len(s.data) {
		return 0, s.end
	}
	n := min(len(p), len(s.data)-s.given)
	if len(s.chunks) > 0 {
		n = min(n, max(s.chunks[0], 1))
		s.chunks = s.chunks[1:]
	}
	copy(p, s.data[s.given:s.given+n])
	s.given += n
	return n, nil
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

var _ net.Error = timeoutError{}

func TestReadLeavesRest(t *testing.T) {
	data := []byte(`{"query":"x"}GET /next HTTP/1.1` + "\r\n\r\n")
	for _, chunks := range [][]int{nil, {1}, {3, 1, 100}, {13}, {12, 1}, {14}} {
		s := &source{data: data, chunks: append([]int(nil), chunks...), end: io.EOF}
		got, f := Read(s, 13)
		if f != nil || string(got) != `{"query":"x"}` || len(got) != cap(got) {
			t.Fatalf("%v: %q %+v cap %d", chunks, got, f, cap(got))
		}
		if s.given != 13 {
			t.Errorf("%v: %d bytes taken from the source", chunks, s.given)
		}
		rest, _ := io.ReadAll(s)
		if string(rest) != "GET /next HTTP/1.1\r\n\r\n" {
			t.Errorf("%v: %q", chunks, rest)
		}
	}
}

func TestReadShortBodies(t *testing.T) {
	for _, c := range []struct {
		data   string
		n      int
		end    error
		reason string
	}{
		{"", 1, io.EOF, ReasonShort},
		{"abc", 4, io.EOF, ReasonShort},
		{"abc", 4, errors.New("connection reset by peer"), ReasonShort},
		{"abc", 4, net.ErrClosed, ReasonShort},
		{"abc", 4, timeoutError{}, ReasonTimeout},
		{"", 8192, timeoutError{}, ReasonTimeout},
		{"abc", 4, os.ErrDeadlineExceeded, ReasonTimeout},
	} {
		got, f := Read(&source{data: []byte(c.data), end: c.end}, c.n)
		if got != nil || f == nil || f.Status != 400 || f.Reason != c.reason {
			t.Errorf("%q %d %v: %q %+v", c.data, c.n, c.end, got, f)
		}
	}
}

// a reader that hands back bytes together with an error: the bytes count, the error decides only when short
func TestReadDataWithError(t *testing.T) {
	got, f := Read(iotest.DataErrReader(bytes.NewReader([]byte("abcd"))), 4)
	if f != nil || string(got) != "abcd" {
		t.Errorf("%q %+v", got, f)
	}
}

func FuzzFraming(f *testing.F) {
	for _, v := range []string{"1", "8192", "8193", "0", "00", "-1", "+5", "05", " 5", "5 ", "", "99999999999999999999", "1e3"} {
		f.Add(v, "", false, false)
	}
	f.Add("5", "5", false, false)
	f.Add("5", "", true, false)
	f.Add("5", "", false, true)
	f.Fuzz(func(t *testing.T, length, second string, coding, expect bool) {
		pairs := []string{"Content-Length", length}
		if second != "" {
			pairs = append(pairs, "Content-Length", second)
		}
		if coding {
			pairs = append(pairs, "Transfer-Encoding", "chunked")
		}
		if expect {
			pairs = append(pairs, "Expect", "100-continue")
		}
		n, fl := Framing(fields(pairs...))
		if fl != nil {
			if n != 0 || fl.Status != 400 && fl.Status != 417 {
				t.Fatalf("%q: %d %+v", pairs, n, fl)
			}
			return
		}
		if strconv.Itoa(n) != length || n < 1 || n > MaxLength || second != "" || coding || expect {
			t.Fatalf("%q taken as %d", pairs, n)
		}
	})
}

func FuzzRead(f *testing.F) {
	f.Add([]byte(`{"query":"x"}`), 13, []byte{1, 2, 3}, false)
	f.Add([]byte("abc"), 4, []byte{}, true)
	f.Add(bytes.Repeat([]byte("z"), 9000), 8192, []byte{255, 0, 7}, false)
	f.Fuzz(func(t *testing.T, data []byte, n int, chunks []byte, timeout bool) {
		if n < 1 || n > MaxLength {
			return
		}
		var end error = io.EOF
		if timeout {
			end = timeoutError{}
		}
		sizes := make([]int, len(chunks))
		for i, c := range chunks {
			sizes[i] = int(c)
		}
		s := &source{data: data, chunks: sizes, end: end}
		got, fl := Read(s, n)
		if s.given > n {
			t.Fatalf("took %d bytes for a body of %d", s.given, n)
		}
		if len(data) >= n {
			if fl != nil || !bytes.Equal(got, data[:n]) || len(got) != cap(got) {
				t.Fatalf("%d of %d: %q %+v", n, len(data), got, fl)
			}
			return
		}
		want := ReasonShort
		if timeout {
			want = ReasonTimeout
		}
		if got != nil || fl == nil || fl.Reason != want {
			t.Fatalf("%d of %d: %q %+v", n, len(data), got, fl)
		}
	})
}
