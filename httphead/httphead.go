// Package httphead reads an HTTP/1.x request head from raw bytes and checks it against a strict grammar.
//
// The request line, the header lines and the blank line share one byte budget. Header lines end in CRLF and carry
// no other CR, no obs-fold continuation and no mbox "From " line; names are tokens. The request target is
// origin-form only and is kept byte for byte: off-grammar input is refused. `%` is refused anywhere in the target,
// except in the query when the lexer's QueryPercent allows it (the query is then decoded elsewhere, strictly, for
// declared parameters only); the path never holds one. A head the lexer accepts is also one net/http's server
// parser accepts without an answer of its own (Host, framing and Expect rules).
package httphead

import (
	"bytes"
	"strconv"
)

const (
	// MaxHeadBytes is the budget of the request line, the header lines and the blank line together.
	MaxHeadBytes = 8192
	// MaxLines counts the lines after the request line, the blank line included.
	MaxLines      = 100
	MaxPathBytes  = 512
	MaxQueryBytes = 512
	MaxSegments   = 16
)

// Target is a parsed request line.
type Target struct {
	Method   string
	Path     string
	Query    string
	HasQuery bool
	Segments []string
	Proto    string
}

// QueryNames is the name part of each non-empty `&`-separated query part, in order.
func (t Target) QueryNames() []string {
	if !t.HasQuery {
		return nil
	}
	var names []string
	for _, part := range bytes.Split([]byte(t.Query), []byte("&")) {
		if len(part) == 0 {
			continue
		}
		name, _, _ := bytes.Cut(part, []byte("="))
		names = append(names, string(name))
	}
	return names
}

// parseRequestLine parses `METHOD SP origin-form SP HTTP/1.x CRLF`. method is [A-Z]{1,16}. path is segments of
// [A-Za-z0-9_-]+, no empty segment, at most 512 bytes and 16 segments. query allows a fixed safe set of bytes, at
// most 512, and `%` only when percent is set. version is HTTP/1.0 or HTTP/1.1
func parseRequestLine(line []byte, percent bool) (Target, bool) {
	rest, ok := bytes.CutSuffix(line, []byte("\r\n"))
	if !ok {
		return Target{}, false
	}
	method, rest, ok := bytes.Cut(rest, []byte(" "))
	if !ok || len(method) < 1 || len(method) > 16 {
		return Target{}, false
	}
	for _, b := range method {
		if b < 'A' || b > 'Z' {
			return Target{}, false
		}
	}
	target, proto, ok := bytes.Cut(rest, []byte(" "))
	if !ok || string(proto) != "HTTP/1.1" && string(proto) != "HTTP/1.0" {
		return Target{}, false
	}
	path, query, hasQuery := bytes.Cut(target, []byte("?"))
	if len(path) > MaxPathBytes || len(path) < 2 || path[0] != '/' {
		return Target{}, false
	}
	segments := bytes.Split(path[1:], []byte("/"))
	if len(segments) > MaxSegments {
		return Target{}, false
	}
	t := Target{Method: string(method), Path: string(path), Proto: string(proto), HasQuery: hasQuery}
	for _, s := range segments {
		if len(s) == 0 {
			return Target{}, false
		}
		for _, b := range s {
			if !segmentByte(b) {
				return Target{}, false
			}
		}
		t.Segments = append(t.Segments, string(s))
	}
	if hasQuery {
		if len(query) > MaxQueryBytes {
			return Target{}, false
		}
		for _, b := range query {
			if !queryByte(b) && !(percent && b == '%') {
				return Target{}, false
			}
		}
		t.Query = string(query)
	}
	return t, true
}

func segmentByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-'
}

func queryByte(b byte) bool {
	if segmentByte(b) {
		return true
	}
	switch b {
	case '.', '~', '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', ':', '@', '/', '?':
		return true
	}
	return false
}

// Field is one header field: the name as sent and the value after the colon with leading spaces and tabs
// removed. Trailing whitespace is kept, so strict value grammars refuse it.
type Field struct {
	Name  string
	Value string
}

// Head is a request head that passed every check.
type Head struct {
	RequestLine []byte
	Target      Target
	Fields      []Field
}

// Values are the values of every field named name, compared without ASCII case, in order.
func (h *Head) Values(name string) []string {
	var out []string
	for _, f := range h.Fields {
		if EqualFold(f.Name, name) {
			out = append(out, f.Value)
		}
	}
	return out
}

// Has reports whether any field is named name.
func (h *Head) Has(name string) bool {
	for _, f := range h.Fields {
		if EqualFold(f.Name, name) {
			return true
		}
	}
	return false
}

// Error is a refused head.
type Error struct {
	Status int
	Reason string
	// RequestLine is the raw request line when it was read to its LF.
	RequestLine []byte
	// Target is the parsed request line when the refusal came after it parsed.
	Target *Target
}

// Lexer reads one head incrementally: Free gives the space to read into, Advance processes what was read.
type Lexer struct {
	buf       []byte
	scan      int
	reqLine   []byte
	lines     int
	fields    []Field
	fieldErr  bool
	head      *Head
	headBytes int
	// QueryPercent, when set, is asked once, as the blank line completes the head and before any check of it,
	// whether the query may hold `%`; unset is no.
	QueryPercent func() bool
}

// NewLexer returns a lexer with an empty budget of MaxHeadBytes.
func NewLexer() *Lexer {
	return &Lexer{buf: make([]byte, 0, MaxHeadBytes)}
}

// Free is the unread part of the budget; reads go there.
func (l *Lexer) Free() []byte {
	return l.buf[len(l.buf):cap(l.buf)]
}

// Buffered is how many bytes have been read.
func (l *Lexer) Buffered() int {
	return len(l.buf)
}

// RequestLine is the request line once its LF was read, else nil.
func (l *Lexer) RequestLine() []byte {
	return l.reqLine
}

// Head is the accepted head once Advance reported done.
func (l *Lexer) Head() *Head {
	return l.head
}

// Bytes is everything read so far, the head and what followed it.
func (l *Lexer) Bytes() []byte {
	return l.buf
}

// Rest is what was read after the head.
func (l *Lexer) Rest() []byte {
	return l.buf[l.headBytes:]
}

// Advance takes n more bytes, written into Free. It reports done once the blank line ended the head, or the
// refusal.
func (l *Lexer) Advance(n int) (bool, *Error) {
	l.buf = l.buf[:len(l.buf)+n]
	for {
		i := bytes.IndexByte(l.buf[l.scan:], '\n')
		if i < 0 {
			break
		}
		start, end := l.scan, l.scan+i+1
		l.scan = end
		ln := l.buf[start:end]
		if l.reqLine == nil {
			l.reqLine = ln
			if allSpace(ln) {
				return false, &Error{Status: 400, Reason: "syntax", RequestLine: ln}
			}
			continue
		}
		if !lineShape(ln) {
			return false, &Error{Status: 400, Reason: "syntax", RequestLine: l.reqLine}
		}
		l.lines++
		if l.lines > MaxLines {
			return false, &Error{Status: 431, Reason: "headers_too_large", RequestLine: l.reqLine}
		}
		if len(ln) == 2 {
			l.headBytes = end
			return l.finish()
		}
		l.addField(ln[:len(ln)-2])
	}
	if len(l.buf) == cap(l.buf) {
		return false, &Error{Status: 431, Reason: "headers_too_large", RequestLine: l.reqLine}
	}
	return false, nil
}

// allSpace reports whether a line holds only whitespace: tab, LF, VT, FF, CR, 0x1c to 0x1f, space, 0x85 and 0xa0.
func allSpace(ln []byte) bool {
	for _, b := range ln {
		switch b {
		case '\t', '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x1f, ' ', 0x85, 0xa0:
		default:
			return false
		}
	}
	return true
}

// lineShape checks a header line or the blank line: CRLF at the end and no other CR, no continuation, no mbox
// "From " line.
func lineShape(ln []byte) bool {
	if len(ln) < 2 || ln[len(ln)-2] != '\r' || bytes.IndexByte(ln[:len(ln)-2], '\r') >= 0 {
		return false
	}
	return ln[0] != ' ' && ln[0] != '\t' && !bytes.HasPrefix(ln, []byte("From "))
}

func (l *Lexer) addField(ln []byte) {
	name, value, ok := bytes.Cut(ln, []byte(":"))
	if !ok || !token(name) {
		l.fieldErr = true
		return
	}
	value = bytes.TrimLeft(value, " \t")
	for _, b := range value {
		if b < 0x20 && b != '\t' || b == 0x7f {
			l.fieldErr = true
			return
		}
	}
	l.fields = append(l.fields, Field{Name: string(name), Value: string(value)})
}

func (l *Lexer) finish() (bool, *Error) {
	percent := l.QueryPercent != nil && l.QueryPercent()
	t, ok := parseRequestLine(l.reqLine, percent)
	if !ok {
		return false, &Error{Status: 400, Reason: "syntax", RequestLine: l.reqLine}
	}
	refuse := func(status int, reason string) (bool, *Error) {
		return false, &Error{Status: status, Reason: reason, RequestLine: l.reqLine, Target: &t}
	}
	if l.fieldErr {
		return refuse(400, "syntax")
	}
	h := &Head{RequestLine: l.reqLine, Target: t, Fields: l.fields}
	if !hostOK(h) {
		return refuse(400, "host")
	}
	if !framingOK(h) {
		return refuse(400, "body")
	}
	if expect := h.Values("Expect"); len(expect) > 0 {
		if v := trimOWS(expect[0]); v != "" && !hasToken(v, "100-continue") {
			return refuse(417, "expect")
		}
	}
	l.head = h
	return true, nil
}

// the rules below refuse what net/http's server would answer itself before any handler runs: a missing,
// repeated or malformed Host, transfer codings and lengths it cannot frame, and expectations other than
// 100-continue; refusing them here keeps the reply and the log line the gateway's own.

func hostOK(h *Head) bool {
	hosts := h.Values("Host")
	if len(hosts) > 1 || len(hosts) == 0 && h.Target.Proto == "HTTP/1.1" {
		return false
	}
	for _, v := range hosts {
		for _, b := range []byte(trimOWS(v)) {
			if !hostByte(b) {
				return false
			}
		}
	}
	return true
}

func hostByte(b byte) bool {
	if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' {
		return true
	}
	switch b {
	case '!', '$', '%', '&', '(', ')', '*', '+', ',', '-', '.', ':', ';', '=', '[', '\'', ']', '_', '~':
		return true
	}
	return false
}

func framingOK(h *Head) bool {
	lengths := h.Values("Content-Length")
	if len(lengths) > 0 {
		first := trimOWS(lengths[0])
		for _, v := range lengths[1:] {
			if trimOWS(v) != first {
				return false
			}
		}
		if _, err := strconv.ParseUint(first, 10, 63); err != nil {
			return false
		}
	}
	if h.Target.Proto != "HTTP/1.1" {
		return true
	}
	codings := h.Values("Transfer-Encoding")
	if len(codings) == 0 {
		return true
	}
	return len(codings) == 1 && EqualFold(trimOWS(codings[0]), "chunked") && !h.Has("Trailer")
}

func trimOWS(s string) string {
	return string(bytes.Trim([]byte(s), " \t"))
}

// hasToken is net/http's: token appears in v, without ASCII case, bounded by the string's ends, spaces, tabs
// or commas.
func hasToken(v, token string) bool {
	for sp := 0; sp+len(token) <= len(v); sp++ {
		if sp > 0 && !tokenBoundary(v[sp-1]) {
			continue
		}
		if end := sp + len(token); end != len(v) && !tokenBoundary(v[end]) {
			continue
		}
		if EqualFold(v[sp:sp+len(token)], token) {
			return true
		}
	}
	return false
}

func tokenBoundary(b byte) bool {
	return b == ' ' || b == ',' || b == '\t'
}

func token(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !tokenByte(c) {
			return false
		}
	}
	return true
}

func tokenByte(c byte) bool {
	if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// EqualFold compares two strings without ASCII case; other bytes compare exactly.
func EqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if x >= 'A' && x <= 'Z' {
			x += 'a' - 'A'
		}
		if y >= 'A' && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// Parse runs a lexer over data: the head and the bytes after it, the refusal, or neither when data ends inside
// the head.
func Parse(data []byte) (*Head, []byte, *Error) {
	l := NewLexer()
	for {
		n := copy(l.Free(), data)
		data = data[n:]
		done, err := l.Advance(n)
		if err != nil {
			return nil, nil, err
		}
		if done {
			return l.Head(), l.Rest(), nil
		}
		if len(data) == 0 {
			return nil, nil, nil
		}
	}
}

// RawParts are the method and path of a request line that did not parse, for the log: the method only when it
// is [A-Z]{1,16}; the path is what follows the first whitespace run, cut at whitespace (the set allSpace takes),
// `?` or `#`.
func RawParts(line []byte) (*string, string) {
	i := 0
	for i < len(line) && !isSpace(line[i]) {
		i++
	}
	method := string(line[:i])
	for i < len(line) && isSpace(line[i]) {
		i++
	}
	j := i
	for j < len(line) && !isSpace(line[j]) && line[j] != '?' && line[j] != '#' {
		j++
	}
	path := string(line[i:j])
	if len(method) < 1 || len(method) > 16 {
		return nil, path
	}
	for k := 0; k < len(method); k++ {
		if method[k] < 'A' || method[k] > 'Z' {
			return nil, path
		}
	}
	return &method, path
}

func isSpace(b byte) bool {
	return allSpace([]byte{b})
}
