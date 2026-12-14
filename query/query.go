// Package query checks a request's query against a route's declared parameters and rebuilds it canonically.
//
// A query is `&`-separated parts, each `name=value` with a non-empty name; `;` is no separator. Names are
// compared as sent, undecoded, by the spec's case: without ASCII case or byte for byte. Only a declared
// parameter's value is decoded: `+` is a space and `%XX` a byte, strictly (a `%` without two hex digits, invalid
// UTF-8 or a control character is refused), and the decoded value must match the parameter's pattern whole.
//
// The checks run in this order, the first failure deciding: an empty part, a part without `=` or an empty name
// (400 query_syntax); a name twice (400 query_dup); an undeclared name (403 query); a value that fails to decode
// (400 query_encoding); a value its pattern refuses (403 query); a required parameter absent (403 query); a
// rebuilt query over MaxBytes (400 query_size). A bare `?` is one empty part.
//
// The rebuilt query holds the declared parameters present, sorted by name byte for byte, each written with its
// declared name and its value percent-encoded with every byte but A-Z a-z 0-9 - . _ ~ escaped in upper-case hex,
// so a parser that splits at `&` and percent-decodes once reads the same values, whatever its `+` or `;`
// convention. A parser that turns `+` into a space after decoding reads an escaped `+` as a space: a profile for
// such an upstream keeps `+` out of its patterns.
package query

import (
	"errors"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxBytes caps the rebuilt query.
const MaxBytes = 512

// Param is one declared parameter. Pattern must match a whole decoded value.
type Param struct {
	Name     string
	Pattern  *regexp.Regexp
	Required bool
}

// Spec is a route's declared parameters, sorted by name.
type Spec struct {
	params []Param
	fold   bool
}

// NewSpec sorts the parameters by name; fold compares names without ASCII case. Two names equal under that
// comparison are an error.
func NewSpec(params []Param, fold bool) (*Spec, error) {
	if len(params) == 0 {
		return nil, errors.New("no parameters")
	}
	s := &Spec{params: append([]Param(nil), params...), fold: fold}
	sort.Slice(s.params, func(i, j int) bool { return s.params[i].Name < s.params[j].Name })
	seen := map[string]bool{}
	for _, p := range s.params {
		k := s.key(p.Name)
		if seen[k] {
			return nil, errors.New("parameter " + p.Name + " declared twice")
		}
		seen[k] = true
	}
	return s, nil
}

// Params are the declared parameters in canonical order.
func (s *Spec) Params() []Param {
	return s.params
}

func (s *Spec) key(name string) string {
	if !s.fold {
		return name
	}
	b := []byte(name)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// Failure is a refused query: its status and log reason.
type Failure struct {
	Status int
	Reason string
}

var (
	errSyntax   = &Failure{400, "query_syntax"}
	errDup      = &Failure{400, "query_dup"}
	errEncoding = &Failure{400, "query_encoding"}
	errSize     = &Failure{400, "query_size"}
	errQuery    = &Failure{403, "query"}
)

// Check checks a raw query, present when has (a `?` was sent), and returns its canonical form, empty when no
// declared parameter was sent.
func (s *Spec) Check(raw string, has bool) (string, *Failure) {
	var parts []string
	if has {
		parts = strings.Split(raw, "&")
	}
	names := make([]string, len(parts))
	values := make([]string, len(parts))
	for i, part := range parts {
		name, value, ok := strings.Cut(part, "=")
		if !ok || name == "" {
			return "", errSyntax
		}
		names[i], values[i] = name, value
	}
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		k := s.key(n)
		if seen[k] {
			return "", errDup
		}
		seen[k] = true
	}
	which := make([]int, len(names))
	for i, n := range names {
		if which[i] = s.index(n); which[i] < 0 {
			return "", errQuery
		}
	}
	decoded := make([]string, len(values))
	for i, v := range values {
		var ok bool
		if decoded[i], ok = Decode(v); !ok {
			return "", errEncoding
		}
	}
	got := make([]*string, len(s.params))
	for i, j := range which {
		if !s.params[j].Pattern.MatchString(decoded[i]) {
			return "", errQuery
		}
		got[j] = &decoded[i]
	}
	var b strings.Builder
	for j, p := range s.params {
		if got[j] == nil {
			if p.Required {
				return "", errQuery
			}
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.Name + "=" + Encode(*got[j]))
	}
	if b.Len() > MaxBytes {
		return "", errSize
	}
	return b.String(), nil
}

func (s *Spec) index(name string) int {
	k := s.key(name)
	for j, p := range s.params {
		if s.key(p.Name) == k {
			return j
		}
	}
	return -1
}

// Decode decodes a form-encoded value strictly: `+` is a space, `%` must start two hex digits, and the result
// must be valid UTF-8 with no control character (C0, DEL or C1).
func Decode(s string) (string, bool) {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '+':
			b = append(b, ' ')
		case '%':
			if i+2 >= len(s) {
				return "", false
			}
			hi, lo := unhex(s[i+1]), unhex(s[i+2])
			if hi < 0 || lo < 0 {
				return "", false
			}
			b = append(b, byte(hi<<4|lo))
			i += 2
		default:
			b = append(b, c)
		}
	}
	if !utf8.Valid(b) {
		return "", false
	}
	for _, r := range string(b) {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return string(b), true
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func unreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

// Encode percent-encodes every byte of s but A-Z a-z 0-9 - . _ ~, in upper-case hex.
func Encode(s string) string {
	const hexdigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if unreserved(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexdigits[c>>4])
			b.WriteByte(hexdigits[c&15])
		}
	}
	return b.String()
}
