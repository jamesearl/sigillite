// Package rules parses and matches path rules of the form "GET /Seg/Seg".
//
// Literal segments are [A-Za-z0-9_-]+ and compare by the profile's path case. `*` matches one segment: any
// segment in a deny rule, one of [A-Za-z0-9-]{1,64} in a route. `**`, in deny rules only and only as the last
// segment, matches zero or more segments.
package rules

import (
	"errors"
	"strings"
)

// MaxSegments is the longest rule and the longest request path, in segments.
const MaxSegments = 16

// Case is how literal segments compare.
type Case int

const (
	// Insensitive compares ASCII letters without case, as ASP.NET routing does.
	Insensitive Case = iota
	// Sensitive compares bytes exactly.
	Sensitive
)

// Rule is one parsed rule.
type Rule struct {
	// Text is the rule as written, "METHOD /path".
	Text     string
	Method   string
	Segments []string
	Deny     bool
	folded   []string
	tail     bool
}

var errRule = errors.New("want METHOD /Segment/Segment")

// Parse reads a rule written as "METHOD /path": one space, an upper-case method, a path of literal, `*` and
// (deny only, last only) `**` segments.
func Parse(text string, deny bool, c Case) (Rule, error) {
	method, path, ok := strings.Cut(text, " ")
	if !ok {
		return Rule{}, errRule
	}
	return New(method, path, deny, c)
}

// New builds a rule from its method and path.
func New(method, path string, deny bool, c Case) (Rule, error) {
	if !methodToken(method) || !strings.HasPrefix(path, "/") {
		return Rule{}, errRule
	}
	segments := strings.Split(path[1:], "/")
	if len(segments) > MaxSegments {
		return Rule{}, errors.New("more than 16 segments")
	}
	for i, s := range segments {
		switch {
		case s == "**":
			if !deny || i != len(segments)-1 {
				return Rule{}, errors.New("** only ends a deny rule")
			}
		case s == "*":
		case !LiteralSegment(s):
			return Rule{}, errors.New("bad segment")
		}
	}
	r := Rule{Text: method + " " + path, Method: method, Segments: segments, Deny: deny}
	r.folded = Fold(segments, c)
	if segments[len(segments)-1] == "**" {
		r.tail = true
		r.folded = r.folded[:len(r.folded)-1]
	}
	return r, nil
}

func methodToken(m string) bool {
	if len(m) < 1 || len(m) > 16 {
		return false
	}
	for i := 0; i < len(m); i++ {
		if m[i] < 'A' || m[i] > 'Z' {
			return false
		}
	}
	return true
}

var methods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "DELETE": true, "PATCH": true,
	"OPTIONS": true}

// KnownMethod reports whether m is a method the gateway answers: GET, HEAD, POST, PUT, DELETE, PATCH or OPTIONS.
func KnownMethod(m string) bool {
	return methods[m]
}

// LiteralSegment reports whether s is [A-Za-z0-9_-]+.
func LiteralSegment(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !segmentByte(s[i]) {
			return false
		}
	}
	return true
}

func segmentByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-'
}

// StarSegment reports whether s is [A-Za-z0-9-]{1,64}, what a route's `*` matches.
func StarSegment(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '_' || !segmentByte(s[i]) {
			return false
		}
	}
	return true
}

// Fold returns the segments as a rule with path case c compares them.
func Fold(segments []string, c Case) []string {
	out := make([]string, len(segments))
	for i, s := range segments {
		if c == Insensitive && s != "*" && s != "**" {
			out[i] = asciiLower(s)
		} else {
			out[i] = s
		}
	}
	return out
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// Match reports whether a request path, given as segments folded by Fold, matches the rule's path.
func (r Rule) Match(folded []string) bool {
	return r.overlaps(folded)
}

// Covers reports whether some path matches both the deny rule r and the route.
func (r Rule) Covers(route Rule) bool {
	return r.overlaps(route.folded)
}

// overlaps compares r with a subject: a request's folded segments, or a route's. A subject `*` stands for any
// segment a route's star admits.
func (r Rule) overlaps(subject []string) bool {
	if r.tail {
		if len(subject) < len(r.folded) {
			return false
		}
	} else if len(subject) != len(r.folded) {
		return false
	}
	for i, p := range r.folded {
		if !segmentsOverlap(p, subject[i], r.Deny) {
			return false
		}
	}
	return true
}

func segmentsOverlap(rule, subject string, deny bool) bool {
	if rule == "*" {
		return deny || StarSegment(subject)
	}
	if subject == "*" {
		return StarSegment(rule)
	}
	return rule == subject
}

// Rebuild is the path sent upstream for a request the rule matched: the rule's literal segments as written and
// the request's segments where the rule has `*`.
func (r Rule) Rebuild(segments []string) string {
	var b strings.Builder
	for i, s := range r.Segments {
		b.WriteByte('/')
		if s == "*" {
			b.WriteString(segments[i])
		} else {
			b.WriteString(s)
		}
	}
	return b.String()
}
