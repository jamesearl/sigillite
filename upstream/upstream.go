// Package upstream sends one request to an upstream and reads its reply, with no proxy, no redirects and no
// connection reuse.
//
// The request head is written byte for byte as given; a body follows it, the head then ending with the body's
// Content-Length. The reply is read strictly: an HTTP/1.x status line, at most 100 header lines in 64 KiB with
// no continuation lines, one Content-Length of plain digits or a single chunked coding, and at most MaxBody
// bytes of body. Non-2xx replies are refused before their body is read, and so is a 2xx in any content coding
// but identity (the request asks for identity): one passes only with no Content-Encoding, or with every
// element of every Content-Encoding value `identity`. One deadline covers the connect, the request and the whole
// reply.
package upstream

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/jamesearl/sigillite/httphead"
)

const (
	maxHeadBytes = 64 << 10
	maxLines     = 100
	maxInterim   = 10
)

// Request is the upstream request.
type Request struct {
	Method string
	Host   string
	Port   int
	Path   string
	// Query, when not empty, follows the path after a `?`.
	Query string
	// Header is written in order after the request line.
	Header [][2]string
	// Body, when set, is sent after the head.
	Body    []byte
	Timeout time.Duration
	MaxBody int
}

// Response is a 2xx reply.
type Response struct {
	Status         int
	ContentType    string
	HasContentType bool
	Body           []byte
}

// Error is a failed exchange: 502 or 504, the log reason, and the upstream's status when one was read and
// mattered (0 otherwise).
type Error struct {
	Status         int
	Reason         string
	UpstreamStatus int
}

func failure(err error, upstream int) *Error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return &Error{Status: 504, Reason: "upstream_timeout"}
	}
	return &Error{Status: 502, Reason: "upstream_error", UpstreamStatus: upstream}
}

var errFormat = errors.New("malformed reply")

// Do runs the exchange.
func Do(req Request) (*Response, *Error) {
	deadline := time.Now().Add(req.Timeout)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(req.Host, strconv.Itoa(req.Port)))
	if err != nil {
		return nil, failure(err, 0)
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	var head bytes.Buffer
	target := req.Path
	if req.Query != "" {
		target += "?" + req.Query
	}
	head.WriteString(req.Method + " " + target + " HTTP/1.1\r\n")
	for _, h := range req.Header {
		head.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	if req.Body != nil {
		head.WriteString("Content-Length: " + strconv.Itoa(len(req.Body)) + "\r\n")
	}
	head.WriteString("\r\n")
	head.Write(req.Body)
	if _, err := conn.Write(head.Bytes()); err != nil {
		return nil, failure(err, 0)
	}
	return ReadResponse(bufio.NewReader(conn), req.MaxBody)
}

type header struct {
	name, value string
}

func values(hs []header, name string) []string {
	var out []string
	for _, h := range hs {
		if httphead.EqualFold(h.name, name) {
			out = append(out, h.value)
		}
	}
	return out
}

// ReadResponse reads one reply from r; a timeout on r's source is a 504.
func ReadResponse(r *bufio.Reader, maxBody int) (*Response, *Error) {
	var status int
	var hs []header
	for interim := 0; ; interim++ {
		var err error
		status, hs, err = readHead(r)
		if err != nil {
			return nil, failure(err, 0)
		}
		if status != 100 {
			break
		}
		if interim == maxInterim {
			return nil, failure(errFormat, 0)
		}
	}
	if status == 401 || status == 403 {
		return nil, &Error{Status: 502, Reason: "upstream_auth", UpstreamStatus: status}
	}
	if status < 200 || status > 299 {
		return nil, &Error{Status: 502, Reason: "upstream_status", UpstreamStatus: status}
	}
	if !identity(values(hs, "Content-Encoding")) {
		return nil, &Error{Status: 502, Reason: "upstream_encoding", UpstreamStatus: status}
	}
	resp := &Response{Status: status}
	if cts := values(hs, "Content-Type"); len(cts) > 0 {
		resp.HasContentType = true
		resp.ContentType = join(cts)
	}
	length := -1
	if cls := values(hs, "Content-Length"); len(cls) > 0 {
		if len(cls) != 1 || !digits(cls[0]) {
			return nil, failure(errFormat, status)
		}
		// 19 digits always fit a uint64; a length past the int range only has to exceed the cap
		n, _ := strconv.ParseUint(cls[0], 10, 64)
		length = int(min(n, uint64(math.MaxInt)))
	}
	chunked := false
	if tes := values(hs, "Transfer-Encoding"); len(tes) > 0 {
		if len(tes) != 1 || !httphead.EqualFold(trim(tes[0]), "chunked") {
			return nil, failure(errFormat, status)
		}
		chunked = true
	}
	if status == 204 {
		return resp, nil
	}
	var err error
	switch {
	case chunked:
		resp.Body, err = readChunked(r, maxBody)
		if err != nil {
			return nil, failure(err, 0)
		}
	case length >= 0:
		resp.Body, err = readLength(r, length, maxBody)
		if err != nil {
			return nil, failure(err, status)
		}
	default:
		resp.Body, err = io.ReadAll(io.LimitReader(r, int64(maxBody)+1))
		if err != nil {
			return nil, failure(err, status)
		}
	}
	if len(resp.Body) > maxBody {
		return nil, &Error{Status: 502, Reason: "upstream_too_large", UpstreamStatus: status}
	}
	return resp, nil
}

// readLength reads a declared length, or one byte past the cap when the length is larger.
func readLength(r *bufio.Reader, length, maxBody int) ([]byte, error) {
	want := min(length, maxBody+1)
	buf := make([]byte, want)
	n, err := io.ReadFull(r, buf)
	if err == io.ErrUnexpectedEOF || err == io.EOF {
		return nil, errFormat
	}
	return buf[:n], err
}

func join(vs []string) string {
	out := vs[0]
	for _, v := range vs[1:] {
		out += ", " + v
	}
	return out
}

// readLine reads one line ending in LF, its CR optional, charging budget.
func readLine(r *bufio.Reader, budget *int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > *budget {
			return nil, errFormat
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF {
			return nil, errFormat
		}
		if err != nil {
			return nil, err
		}
		*budget -= len(line)
		line = bytes.TrimSuffix(line[:len(line)-1], []byte("\r"))
		if bytes.IndexByte(line, '\r') >= 0 {
			return nil, errFormat
		}
		return line, nil
	}
}

func readHead(r *bufio.Reader) (int, []header, error) {
	budget := maxHeadBytes
	line, err := readLine(r, &budget)
	if err != nil {
		return 0, nil, err
	}
	status, ok := statusLine(line)
	if !ok {
		return 0, nil, errFormat
	}
	var hs []header
	for n := 1; ; n++ {
		if n > maxLines {
			return 0, nil, errFormat
		}
		line, err := readLine(r, &budget)
		if err != nil {
			return 0, nil, err
		}
		if len(line) == 0 {
			return status, hs, nil
		}
		name, value, found := bytes.Cut(line, []byte(":"))
		if !found || line[0] == ' ' || line[0] == '\t' || !token(name) {
			return 0, nil, errFormat
		}
		hs = append(hs, header{string(name), string(bytes.TrimLeft(value, " \t"))})
	}
}

// statusLine parses "HTTP/1.x DDD[ reason]".
func statusLine(line []byte) (int, bool) {
	if len(line) < 12 || string(line[:7]) != "HTTP/1." || line[7] < '0' || line[7] > '9' || line[8] != ' ' {
		return 0, false
	}
	code := line[9:12]
	for _, c := range code {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	if len(line) > 12 && line[12] != ' ' {
		return 0, false
	}
	n, _ := strconv.Atoi(string(code))
	return n, n >= 100
}

func readChunked(r *bufio.Reader, maxBody int) ([]byte, error) {
	var body []byte
	budget := maxHeadBytes
	for {
		line, err := readLine(r, &budget)
		if err != nil {
			return nil, err
		}
		size, _, _ := bytes.Cut(line, []byte(";"))
		if len(size) == 0 || len(size) > 16 {
			return nil, errFormat
		}
		n, err := strconv.ParseUint(string(size), 16, 63)
		if err != nil {
			return nil, errFormat
		}
		if n == 0 {
			for i := 0; ; i++ {
				if i == maxLines {
					return nil, errFormat
				}
				t, err := readLine(r, &budget)
				if err != nil {
					return nil, err
				}
				if len(t) == 0 {
					return body, nil
				}
			}
		}
		take := min(int(n), maxBody+1-len(body))
		start := len(body)
		body = append(body, make([]byte, take)...)
		if _, err := io.ReadFull(r, body[start:]); err != nil {
			return nil, eofFormat(err)
		}
		if len(body) > maxBody {
			return body, nil
		}
		end, err := readLine(r, &budget)
		if err != nil {
			return nil, err
		}
		if len(end) != 0 {
			return nil, errFormat
		}
	}
}

func eofFormat(err error) error {
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return errFormat
	}
	return err
}

func digits(s string) bool {
	if len(s) < 1 || len(s) > 19 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// identity reports whether Content-Encoding values name no coding but identity, an empty element included.
func identity(vs []string) bool {
	for _, v := range vs {
		for _, c := range strings.Split(v, ",") {
			if !httphead.EqualFold(trim(c), "identity") {
				return false
			}
		}
	}
	return true
}

func trim(s string) string {
	return string(bytes.Trim([]byte(s), " \t"))
}

func token(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || bytes.IndexByte([]byte("!#$%&'*+-.^_`|~"), c) >= 0) {
			return false
		}
	}
	return true
}
