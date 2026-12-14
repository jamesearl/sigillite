// Package projection builds a new JSON document from the kept paths of a JSON reply, a route's keep-list.
//
// The path grammar and how a reply is projected are on the Profiles page at https://jamesearl.github.io/sigillite/.
package projection

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"
)

const (
	// MaxPaths caps a keep-list.
	MaxPaths = 64
	// MaxSteps caps a path.
	MaxSteps = 8
	// MaxName caps a name; at 31 bytes a name never holds the 32-character run the log redacts.
	MaxName = 31
	// MaxDepth caps how many arrays and objects a reply nests.
	MaxDepth = 32
	// MaxBody caps a reply, so a member name's offset in it stays under 2^31.
	MaxBody = 1 << 30
)

// The reasons a reply is refused.
const (
	ReasonSyntax    = "projection_syntax"
	ReasonBOM       = "projection_bom"
	ReasonUTF8      = "projection_utf8"
	ReasonSurrogate = "projection_surrogate"
	ReasonNonFinite = "projection_non_finite"
	ReasonTrailing  = "projection_trailing_data"
	ReasonDepth     = "projection_depth"
	ReasonDuplicate = "projection_duplicate_key"
	ReasonType      = "projection_type"
	// ReasonTooLarge refuses a reply over MaxBody.
	ReasonTooLarge = "projection_too_large"
)

// Error is a refused reply.
type Error struct {
	Reason string
}

type kind uint8

const (
	leaf kind = iota
	object
	array
)

// node is one position of the keep-list: a kept value, an object with kept members, or an array.
type node struct {
	kind kind
	// for an object, the member names, their nodes, and where their seen flags start in a projection's flags
	names    map[string]int
	children []*node
	seenBase int
	// array
	elem *node
	// leaves are the indexes of the paths at or below this node
	leaves []int
}

// Spec is a validated keep-list.
type Spec struct {
	paths []string
	root  *node
	flags int
}

// Paths are the keep-list's paths in their order.
func (s *Spec) Paths() []string {
	return slices.Clone(s.paths)
}

type step struct {
	each bool
	name string
}

func isName(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

func parsePath(p string) ([]step, error) {
	var steps []step
	for i := 0; i < len(p); {
		if p[i] == '[' {
			if i+1 >= len(p) || p[i+1] != ']' {
				return nil, fmt.Errorf("path %q: `[` not followed by `]`", p)
			}
			steps = append(steps, step{each: true})
			i += 2
			continue
		}
		if i > 0 {
			if p[i] != '.' {
				return nil, fmt.Errorf("path %q: a name after the first step needs a leading `.`", p)
			}
			i++
		}
		j := i
		for j < len(p) && isName(p[j]) {
			j++
		}
		if j == i || j-i > MaxName {
			return nil, fmt.Errorf("path %q: a name is 1 to %d of A-Z a-z 0-9 _ -", p, MaxName)
		}
		steps = append(steps, step{name: p[i:j]})
		i = j
	}
	if len(steps) == 0 || steps[len(steps)-1].each {
		return nil, fmt.Errorf("path %q: a path ends with a name", p)
	}
	if len(steps) > MaxSteps {
		return nil, fmt.Errorf("path %q: at most %d steps", p, MaxSteps)
	}
	return steps, nil
}

// Parse validates a keep-list.
func Parse(paths []string) (*Spec, error) {
	if len(paths) < 1 || len(paths) > MaxPaths {
		return nil, fmt.Errorf("want 1 to %d paths", MaxPaths)
	}
	s := &Spec{paths: slices.Clone(paths)}
	// owner is the path that made each node, for the errors
	owner := map[*node]string{}
	for i, p := range paths {
		steps, err := parsePath(p)
		if err != nil {
			return nil, err
		}
		if s.root == nil {
			s.root = &node{kind: kindOf(steps[0])}
			owner[s.root] = p
		}
		n := s.root
		for k, st := range steps {
			if n.kind == leaf {
				return nil, coverError(owner[n], p)
			}
			if n.kind != kindOf(st) {
				return nil, fmt.Errorf("paths %q and %q need one value to be an array and an object", owner[n], p)
			}
			n.leaves = append(n.leaves, i)
			next := leaf
			if k+1 < len(steps) {
				next = kindOf(steps[k+1])
			}
			if st.each {
				if n.elem == nil {
					n.elem = &node{kind: next}
					owner[n.elem] = p
				}
				n = n.elem
				continue
			}
			if n.names == nil {
				n.names = map[string]int{}
			}
			c, ok := n.names[st.name]
			if !ok {
				c = len(n.children)
				n.names[st.name] = c
				n.children = append(n.children, &node{kind: next})
				owner[n.children[c]] = p
			} else if k+1 == len(steps) {
				return nil, coverError(owner[n.children[c]], p)
			}
			n = n.children[c]
		}
		n.leaves = append(n.leaves, i)
	}
	s.assignFlags(s.root)
	return s, nil
}

func coverError(a, b string) error {
	if a == b {
		return fmt.Errorf("path %q listed twice", a)
	}
	return fmt.Errorf("paths %q and %q: one covers the other", a, b)
}

func kindOf(st step) kind {
	if st.each {
		return array
	}
	return object
}

func (s *Spec) assignFlags(n *node) {
	switch n.kind {
	case object:
		n.seenBase = s.flags
		s.flags += len(n.children)
		for _, c := range n.children {
			s.assignFlags(c)
		}
	case array:
		s.assignFlags(n.elem)
	}
}

// keyRef locates one member name of an open object in four bytes: the offset in the reply of the byte after its
// opening quote, with the top bit set when the name holds an escape.
type keyRef uint32

const hasEscape = 1 << 31

type projector struct {
	data    []byte
	pos     int
	out     []byte
	depth   int
	keys    []keyRef
	seen    []bool
	missing []bool
	reason  string
	// scratch holds two escaped names unescaped, so two can be compared
	scratch [2][]byte
}

var errStop = errors.New("refused")

// Project builds the projection of body; missing are the kept paths absent from it, in keep-list order, nil
// when none is.
func (s *Spec) Project(body []byte) ([]byte, []string, *Error) {
	if len(body) > MaxBody {
		return nil, nil, &Error{Reason: ReasonTooLarge}
	}
	if bytes.HasPrefix(body, []byte("\xef\xbb\xbf")) {
		return nil, nil, &Error{Reason: ReasonBOM}
	}
	if !utf8.Valid(body) {
		return nil, nil, &Error{Reason: ReasonUTF8}
	}
	p := &projector{data: body, seen: make([]bool, s.flags), missing: make([]bool, len(s.paths))}
	if p.value(s.root) != nil {
		return nil, nil, &Error{Reason: p.reason}
	}
	p.ws()
	if p.pos != len(p.data) {
		return nil, nil, &Error{Reason: ReasonTrailing}
	}
	var missing []string
	for i, m := range p.missing {
		if m {
			missing = append(missing, s.paths[i])
		}
	}
	return p.out, missing, nil
}

// Check reads body as Project does and keeps nothing: any JSON document passes, the refusals are Project's.
func Check(body []byte) *Error {
	_, _, err := (&Spec{}).Project(body)
	return err
}

func (p *projector) fail(reason string) error {
	p.reason = reason
	return errStop
}

func (p *projector) ws() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

// value reads one value: n nil skips it, a leaf copies it, an object or array node projects it.
func (p *projector) value(n *node) error {
	p.ws()
	if p.pos >= len(p.data) {
		return p.fail(ReasonSyntax)
	}
	projected := n != nil && n.kind != leaf
	switch c := p.data[p.pos]; c {
	case '{':
		if projected && n.kind != object {
			return p.fail(ReasonType)
		}
		return p.object(n)
	case '[':
		if projected && n.kind != array {
			return p.fail(ReasonType)
		}
		return p.array(n)
	}
	start := p.pos
	if err := p.scalar(); err != nil {
		return err
	}
	if projected {
		return p.fail(ReasonType)
	}
	if n != nil {
		p.out = append(p.out, p.data[start:p.pos]...)
	}
	return nil
}

func (p *projector) scalar() error {
	rest := p.data[p.pos:]
	switch c := rest[0]; {
	case c == '"':
		_, err := p.str()
		return err
	case c == '-' || c >= '0' && c <= '9':
		if bytes.HasPrefix(rest, []byte("-Infinity")) {
			return p.fail(ReasonNonFinite)
		}
		return p.number()
	case bytes.HasPrefix(rest, []byte("NaN")) || bytes.HasPrefix(rest, []byte("Infinity")):
		return p.fail(ReasonNonFinite)
	}
	for _, lit := range []string{"true", "false", "null"} {
		if bytes.HasPrefix(rest, []byte(lit)) {
			p.pos += len(lit)
			return nil
		}
	}
	return p.fail(ReasonSyntax)
}

func (p *projector) digits() int {
	start := p.pos
	for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
		p.pos++
	}
	return p.pos - start
}

func (p *projector) next(c byte) bool {
	if p.pos < len(p.data) && p.data[p.pos] == c {
		p.pos++
		return true
	}
	return false
}

func (p *projector) number() error {
	p.next('-')
	if p.pos < len(p.data) && p.data[p.pos] == '0' {
		p.pos++
	} else if p.digits() == 0 {
		return p.fail(ReasonSyntax)
	}
	if p.next('.') && p.digits() == 0 {
		return p.fail(ReasonSyntax)
	}
	if p.next('e') || p.next('E') {
		if !p.next('+') {
			p.next('-')
		}
		if p.digits() == 0 {
			return p.fail(ReasonSyntax)
		}
	}
	return nil
}

func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range b[:4] {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			r |= rune(c-'A') + 10
		default:
			return 0, false
		}
	}
	return r, true
}

// str reads a string token and reports whether it holds an escape. The reply is valid UTF-8 already.
func (p *projector) str() (bool, error) {
	escaped := false
	for i := p.pos + 1; i < len(p.data); i++ {
		c := p.data[i]
		switch {
		case c == '"':
			p.pos = i + 1
			return escaped, nil
		case c < 0x20:
			return false, p.fail(ReasonSyntax)
		case c != '\\':
			continue
		}
		escaped = true
		if i+1 >= len(p.data) {
			return false, p.fail(ReasonSyntax)
		}
		i++
		switch p.data[i] {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			continue
		case 'u':
		default:
			return false, p.fail(ReasonSyntax)
		}
		r, ok := hex4(p.data[i+1:])
		if !ok {
			return false, p.fail(ReasonSyntax)
		}
		i += 4
		switch {
		case r >= 0xdc00 && r <= 0xdfff:
			return false, p.fail(ReasonSurrogate)
		case r >= 0xd800 && r <= 0xdbff:
			if i+2 >= len(p.data) || p.data[i+1] != '\\' || p.data[i+2] != 'u' {
				return false, p.fail(ReasonSurrogate)
			}
			low, ok := hex4(p.data[i+3:])
			if !ok {
				return false, p.fail(ReasonSyntax)
			}
			if low < 0xdc00 || low > 0xdfff {
				return false, p.fail(ReasonSurrogate)
			}
			i += 6
		}
	}
	return false, p.fail(ReasonSyntax)
}

// unescape appends a string token's value, without its quotes, to dst. The token is one str accepted.
func unescape(dst, tok []byte) []byte {
	for i := 1; i < len(tok)-1; i++ {
		c := tok[i]
		if c != '\\' {
			dst = append(dst, c)
			continue
		}
		i++
		switch tok[i] {
		case 'b':
			dst = append(dst, '\b')
		case 'f':
			dst = append(dst, '\f')
		case 'n':
			dst = append(dst, '\n')
		case 'r':
			dst = append(dst, '\r')
		case 't':
			dst = append(dst, '\t')
		case 'u':
			r, _ := hex4(tok[i+1:])
			i += 4
			if r >= 0xd800 && r <= 0xdbff {
				low, _ := hex4(tok[i+3:])
				r = 0x10000 + (r-0xd800)<<10 + (low - 0xdc00)
				i += 6
			}
			dst = utf8.AppendRune(dst, r)
		default:
			dst = append(dst, tok[i])
		}
	}
	return dst
}

// key is a member name's bytes; one with an escape is unescaped into scratch slot i, valid until the slot's next use.
func (p *projector) key(k keyRef, i int) []byte {
	start := int(k &^ hasEscape)
	rest := p.data[start:]
	if k&hasEscape == 0 {
		return rest[:bytes.IndexByte(rest, '"')]
	}
	end := 0
	for rest[end] != '"' {
		if rest[end] == '\\' {
			end++
		}
		end++
	}
	p.scratch[i] = unescape(p.scratch[i][:0], p.data[start-1:start+end+1])
	return p.scratch[i]
}

// open counts a container against MaxDepth and writes its opening byte when the value is emitted.
func (p *projector) open(n *node) error {
	if p.depth == MaxDepth {
		return p.fail(ReasonDepth)
	}
	p.depth++
	if n != nil {
		p.out = append(p.out, p.data[p.pos])
	}
	p.pos++
	p.ws()
	return nil
}

func (p *projector) array(n *node) error {
	if err := p.open(n); err != nil {
		return err
	}
	elem := n
	if n != nil && n.kind == array {
		elem = n.elem
	}
	if !p.next(']') {
		for first := true; ; first = false {
			if n != nil && !first {
				p.out = append(p.out, ',')
			}
			if err := p.value(elem); err != nil {
				return err
			}
			p.ws()
			if p.next(']') {
				break
			}
			if !p.next(',') {
				return p.fail(ReasonSyntax)
			}
		}
	}
	if n != nil {
		p.out = append(p.out, ']')
	}
	p.depth--
	return nil
}

func (p *projector) object(n *node) error {
	if err := p.open(n); err != nil {
		return err
	}
	projected := n != nil && n.kind == object
	if projected {
		clear(p.seen[n.seenBase : n.seenBase+len(n.children)])
	}
	base := len(p.keys)
	emitted := 0
	if !p.next('}') {
		for {
			p.ws()
			if p.pos >= len(p.data) || p.data[p.pos] != '"' {
				return p.fail(ReasonSyntax)
			}
			start := p.pos
			escaped, err := p.str()
			if err != nil {
				return err
			}
			end := p.pos
			ref := keyRef(start + 1)
			if escaped {
				ref |= hasEscape
			}
			p.keys = append(p.keys, ref)
			p.ws()
			if !p.next(':') {
				return p.fail(ReasonSyntax)
			}
			var child *node
			switch {
			case projected:
				// a kept name is the path's own name, which needs no escape
				name := p.key(ref, 0)
				if c, ok := n.names[string(name)]; ok {
					child = n.children[c]
					p.seen[n.seenBase+c] = true
					p.separate(emitted)
					p.out = append(p.out, '"')
					p.out = append(p.out, name...)
					p.out = append(p.out, '"', ':')
					emitted++
				}
			case n != nil:
				child = n
				p.separate(emitted)
				p.out = append(p.out, p.data[start:end]...)
				p.out = append(p.out, ':')
				emitted++
			}
			if err := p.value(child); err != nil {
				return err
			}
			p.ws()
			if p.next('}') {
				break
			}
			if !p.next(',') {
				return p.fail(ReasonSyntax)
			}
		}
	}
	if p.duplicate(base) {
		return p.fail(ReasonDuplicate)
	}
	p.keys = p.keys[:base]
	if projected {
		for c, child := range n.children {
			if !p.seen[n.seenBase+c] {
				for _, i := range child.leaves {
					p.missing[i] = true
				}
			}
		}
	}
	if n != nil {
		p.out = append(p.out, '}')
	}
	p.depth--
	return nil
}

func (p *projector) separate(emitted int) {
	if emitted > 0 {
		p.out = append(p.out, ',')
	}
}

// duplicate reports whether two member names of the object whose names start at base are equal.
func (p *projector) duplicate(base int) bool {
	keys := p.keys[base:]
	if len(keys) <= 8 {
		for i := range keys {
			for j := i + 1; j < len(keys); j++ {
				if bytes.Equal(p.key(keys[i], 0), p.key(keys[j], 1)) {
					return true
				}
			}
		}
		return false
	}
	slices.SortFunc(keys, func(a, b keyRef) int { return bytes.Compare(p.key(a, 0), p.key(b, 1)) })
	for i := 1; i < len(keys); i++ {
		if bytes.Equal(p.key(keys[i-1], 0), p.key(keys[i], 1)) {
			return true
		}
	}
	return false
}
