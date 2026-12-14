package matcher

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jamesearl/sigillite/projection"
)

// The bounds on a json_shape schema.
const (
	// MaxShapeDepth caps how many shapes deep a schema nests, its root counted.
	MaxShapeDepth = 16
	// MaxShapeNodes caps the shapes in one schema.
	MaxShapeNodes = 256
	// MaxShapeMembers caps an object shape's members.
	MaxShapeMembers = 64
	// MaxEnum caps a string shape's enum.
	MaxEnum = 64
	// MaxNameBytes caps a member name.
	MaxNameBytes = 128
	// MaxStringBytes caps a string shape's max_bytes.
	MaxStringBytes = 8192
	// MaxItems caps an array shape's max_items.
	MaxItems = 4096
)

// saturate bounds a shortest-body count, so nested minimum item counts never overflow
const saturate = 1 << 30

var (
	countRE   = regexp.MustCompile(`^(0|[1-9][0-9]{0,9})$`)
	signedRE  = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,18})$`)
	integerRE = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
)

type kind uint8

const (
	kindObject kind = iota
	kindArray
	kindString
	kindInteger
	kindBoolean
)

var kinds = map[string]kind{"object": kindObject, "array": kindArray, "string": kindString, "integer": kindInteger,
	"boolean": kindBoolean}

// the keys each type takes besides type, required first
var typeKeys = map[kind][2][]string{
	kindObject:  {{"members"}, {"nullable"}},
	kindArray:   {{"items", "max_items"}, {"min_items", "nullable"}},
	kindString:  {{"max_bytes"}, {"min_bytes", "enum", "re", "nullable"}},
	kindInteger: {{"min", "max"}, {"nullable"}},
	kindBoolean: {nil, {"nullable"}},
}

type node struct {
	kind     kind
	nullable bool
	// object
	members map[string]member
	names   []string
	// array
	items              *node
	minItems, maxItems int
	// string
	minBytes, maxBytes int
	enum               []string
	pattern            *regexp.Regexp
	// integer
	min, max int64
}

type member struct {
	shape    *node
	required bool
}

// Shape is a json_shape matcher.
type Shape struct {
	root *node
}

// ParseShape builds the matcher for a schema decoded as config decodes a profile (objects, lists, strings,
// json.Number, booleans and nil), whose shortest body must fit maxBytes. pattern compiles a string shape's re as
// a whole-value match.
func ParseShape(v any, maxBytes int, pattern func(string) (*regexp.Regexp, error)) (*Shape, error) {
	p := &shapeParser{pattern: pattern}
	root, err := p.parse(v, "", 1)
	if err != nil {
		return nil, err
	}
	if n := shortest(root); n > maxBytes {
		return nil, fmt.Errorf("its shortest body is %d bytes, over the limit of %d", n, maxBytes)
	}
	return &Shape{root: root}, nil
}

type shapeParser struct {
	pattern func(string) (*regexp.Regexp, error)
	nodes   int
}

func at(where, key string) string {
	if where == "" {
		return key
	}
	return where + "." + key
}

func shapeError(where, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	if where == "" {
		return fmt.Errorf("%s", msg)
	}
	return fmt.Errorf("%s: %s", where, msg)
}

// shapeFields checks that v is an object with every required key, any of the optional ones and nothing else
func shapeFields(v any, where string, required, optional []string) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, shapeError(where, "want an object")
	}
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return nil, shapeError(where, "missing %q", k)
		}
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if !slices.Contains(required, k) && !slices.Contains(optional, k) {
			return nil, shapeError(where, "unknown key %q", k)
		}
	}
	return m, nil
}

func (p *shapeParser) parse(v any, where string, depth int) (*node, error) {
	if depth > MaxShapeDepth {
		return nil, shapeError(where, "more than %d shapes deep", MaxShapeDepth)
	}
	if p.nodes++; p.nodes > MaxShapeNodes {
		return nil, shapeError(where, "more than %d shapes in the schema", MaxShapeNodes)
	}
	head, err := shapeFields(v, where, []string{"type"}, []string{"members", "items", "max_items", "min_items", "max_bytes",
		"min_bytes", "enum", "re", "min", "max", "nullable"})
	if err != nil {
		return nil, err
	}
	name, _ := head["type"].(string)
	k, ok := kinds[name]
	if !ok {
		return nil, shapeError(at(where, "type"), "want one of object, array, string, integer, boolean")
	}
	keys := typeKeys[k]
	m, err := shapeFields(v, where, append([]string{"type"}, keys[0]...), keys[1])
	if err != nil {
		return nil, err
	}
	n := &node{kind: k}
	if x, ok := m["nullable"]; ok {
		if n.nullable, ok = x.(bool); !ok {
			return nil, shapeError(at(where, "nullable"), "want true or false")
		}
	}
	switch k {
	case kindObject:
		err = p.object(n, m, where, depth)
	case kindArray:
		err = p.array(n, m, where, depth)
	case kindString:
		err = p.string(n, m, where)
	case kindInteger:
		err = integerBounds(n, m, where)
	}
	if err != nil {
		return nil, err
	}
	return n, nil
}

func (p *shapeParser) object(n *node, m map[string]any, where string, depth int) error {
	here := at(where, "members")
	members, ok := m["members"].(map[string]any)
	if !ok {
		return shapeError(here, "want an object")
	}
	if len(members) > MaxShapeMembers {
		return shapeError(here, "at most %d members", MaxShapeMembers)
	}
	n.members = map[string]member{}
	for name := range members {
		n.names = append(n.names, name)
	}
	slices.Sort(n.names)
	for _, name := range n.names {
		mw := at(here, strconv.Quote(name))
		if len(name) < 1 || len(name) > MaxNameBytes {
			return shapeError(mw, "name: want 1 to %d bytes", MaxNameBytes)
		}
		mf, err := shapeFields(members[name], mw, []string{"required", "shape"}, nil)
		if err != nil {
			return err
		}
		required, ok := mf["required"].(bool)
		if !ok {
			return shapeError(at(mw, "required"), "want true or false")
		}
		s, err := p.parse(mf["shape"], at(mw, "shape"), depth+1)
		if err != nil {
			return err
		}
		n.members[name] = member{shape: s, required: required}
	}
	return nil
}

func (p *shapeParser) array(n *node, m map[string]any, where string, depth int) error {
	var err error
	if n.maxItems, err = count(m["max_items"], at(where, "max_items"), 1, MaxItems); err != nil {
		return err
	}
	if x, ok := m["min_items"]; ok {
		if n.minItems, err = count(x, at(where, "min_items"), 0, n.maxItems); err != nil {
			return err
		}
	}
	n.items, err = p.parse(m["items"], at(where, "items"), depth+1)
	return err
}

func (p *shapeParser) string(n *node, m map[string]any, where string) error {
	var err error
	if n.maxBytes, err = count(m["max_bytes"], at(where, "max_bytes"), 1, MaxStringBytes); err != nil {
		return err
	}
	if x, ok := m["min_bytes"]; ok {
		if n.minBytes, err = count(x, at(where, "min_bytes"), 0, n.maxBytes); err != nil {
			return err
		}
	}
	if x, ok := m["re"]; ok {
		text, ok := x.(string)
		if !ok {
			return shapeError(at(where, "re"), "want a string")
		}
		if n.pattern, err = p.pattern(text); err != nil {
			return shapeError(at(where, "re"), "%v", err)
		}
	}
	x, ok := m["enum"]
	if !ok {
		return nil
	}
	list, ok := x.([]any)
	if !ok || len(list) < 1 || len(list) > MaxEnum {
		return shapeError(at(where, "enum"), "want 1 to %d strings", MaxEnum)
	}
	for i, e := range list {
		ew := fmt.Sprintf("%s[%d]", at(where, "enum"), i)
		s, ok := e.(string)
		switch {
		case !ok:
			return shapeError(ew, "want a string")
		case slices.Contains(n.enum, s):
			return shapeError(ew, "listed twice")
		case len(s) < n.minBytes || len(s) > n.maxBytes:
			return shapeError(ew, "outside min_bytes and max_bytes")
		case n.pattern != nil && !n.pattern.MatchString(s):
			return shapeError(ew, "does not match re")
		}
		n.enum = append(n.enum, s)
	}
	return nil
}

func integerBounds(n *node, m map[string]any, where string) error {
	var err error
	if n.min, err = signed(m["min"], at(where, "min")); err != nil {
		return err
	}
	if n.max, err = signed(m["max"], at(where, "max")); err != nil {
		return err
	}
	if n.min > n.max {
		return shapeError(at(where, "min"), "over max")
	}
	return nil
}

// count is a non-negative integer of at most ten digits from lo to hi
func count(v any, where string, lo, hi int) (int, error) {
	num, ok := v.(json.Number)
	if !ok || !countRE.MatchString(string(num)) {
		return 0, shapeError(where, "want an integer")
	}
	i, _ := strconv.Atoi(string(num))
	if i < lo || i > hi {
		return 0, shapeError(where, "want %d to %d", lo, hi)
	}
	return i, nil
}

// signed is an int64 written as a canonical integer
func signed(v any, where string) (int64, error) {
	num, ok := v.(json.Number)
	if !ok || !signedRE.MatchString(string(num)) || num == "-0" {
		return 0, shapeError(where, "want an integer")
	}
	i, err := strconv.ParseInt(string(num), 10, 64)
	if err != nil {
		return 0, shapeError(where, "want an integer")
	}
	return i, nil
}

// shortest is the length of the shortest body a shape takes by its declared bounds: required members only, the
// fewest items, the shortest enum entry or min_bytes, the shortest integer text in range, true, or null where
// the shape is nullable. A pattern may demand more, so it is a lower bound.
func shortest(n *node) int {
	var b int
	switch n.kind {
	case kindObject:
		b = 2
		k := 0
		for _, name := range n.names {
			if m := n.members[name]; m.required {
				b += len(appendString(nil, name)) + 1 + shortest(m.shape)
				if k++; k > 1 {
					b++
				}
			}
		}
	case kindArray:
		b = 2 + n.minItems*shortest(n.items) + max(n.minItems-1, 0)
	case kindString:
		b = 2 + n.minBytes
		for i, e := range n.enum {
			if l := len(appendString(nil, e)); i == 0 || l < b {
				b = l
			}
		}
	case kindInteger:
		switch {
		case n.min > 0:
			b = len(strconv.FormatInt(n.min, 10))
		case n.max < 0:
			b = len(strconv.FormatInt(n.max, 10))
		default:
			b = 1
		}
	case kindBoolean:
		b = 4
	}
	if n.nullable {
		b = min(b, 4)
	}
	return min(b, saturate)
}

// ContentType is application/json.
func (s *Shape) ContentType() string { return "application/json" }

// Media takes one application/json, optionally with charset=utf-8.
func (s *Shape) Media(values []string) *Failure { return jsonMediaType(values) }

// Match returns the gateway's encoding of a body that fits the shape.
func (s *Shape) Match(body []byte) ([]byte, *Failure) {
	if err := projection.Check(body); err != nil {
		return nil, &Failure{Status: 400, Reason: "body_" + strings.TrimPrefix(err.Reason, "projection_")}
	}
	// the strict check passed, so the decode cannot fail
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	dec.Decode(&v)
	return s.root.encode(nil, v)
}

func fault(status int, reason string) ([]byte, *Failure) {
	return nil, &Failure{Status: status, Reason: reason}
}

// encode appends v's encoding to b, or refuses v: members in name order, undeclared and missing members found
// before any member's value is checked, so a body's reason does not depend on how it is spelled
func (n *node) encode(b []byte, v any) ([]byte, *Failure) {
	if v == nil {
		if n.nullable {
			return append(b, "null"...), nil
		}
		return fault(400, ReasonType)
	}
	switch n.kind {
	case kindObject:
		m, ok := v.(map[string]any)
		if !ok {
			return fault(400, ReasonType)
		}
		names := make([]string, 0, len(m))
		for k := range m {
			if _, ok := n.members[k]; !ok {
				return fault(403, ReasonKeys)
			}
			names = append(names, k)
		}
		for _, name := range n.names {
			if _, ok := m[name]; n.members[name].required && !ok {
				return fault(403, ReasonKeys)
			}
		}
		slices.Sort(names)
		b = append(b, '{')
		for i, k := range names {
			if i > 0 {
				b = append(b, ',')
			}
			b = append(appendString(b, k), ':')
			var f *Failure
			if b, f = n.members[k].shape.encode(b, m[k]); f != nil {
				return nil, f
			}
		}
		return append(b, '}'), nil
	case kindArray:
		l, ok := v.([]any)
		if !ok {
			return fault(400, ReasonType)
		}
		if len(l) < n.minItems || len(l) > n.maxItems {
			return fault(403, ReasonValue)
		}
		b = append(b, '[')
		for i, x := range l {
			if i > 0 {
				b = append(b, ',')
			}
			var f *Failure
			if b, f = n.items.encode(b, x); f != nil {
				return nil, f
			}
		}
		return append(b, ']'), nil
	case kindString:
		s, ok := v.(string)
		if !ok {
			return fault(400, ReasonType)
		}
		if len(s) < n.minBytes || len(s) > n.maxBytes || n.enum != nil && !slices.Contains(n.enum, s) ||
			n.pattern != nil && !n.pattern.MatchString(s) {
			return fault(403, ReasonValue)
		}
		return appendString(b, s), nil
	case kindInteger:
		num, ok := v.(json.Number)
		if !ok || !integerRE.MatchString(string(num)) || num == "-0" {
			return fault(400, ReasonType)
		}
		i, err := strconv.ParseInt(string(num), 10, 64)
		if err != nil || i < n.min || i > n.max {
			return fault(403, ReasonValue)
		}
		return strconv.AppendInt(b, i, 10), nil
	}
	t, ok := v.(bool)
	if !ok {
		return fault(400, ReasonType)
	}
	return strconv.AppendBool(b, t), nil
}
