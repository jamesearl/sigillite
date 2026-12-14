package projection

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

var pathSets = [][]string{
	{"[].id", "[].name"}, {"a.b", "a.c", "d"}, {"[].a.b", "[].c"}, {"[][].x"}, {"a[].b"}, {"id"}, {"[].k", "[].K"},
	{"[].tags", "[].id"}, {"a.b.c"}, {"[].a[].b", "[].a[].c"}, listKeep, treeKeep, deepKeep, dashKeep, maxedKeep,
}

type member struct {
	key   string
	value any
}

type ordered []member

type oracleNode struct {
	leaf    bool
	each    *oracleNode
	members map[string]*oracleNode
	paths   []string
}

func oracleTree(paths []string) *oracleNode {
	root := &oracleNode{}
	for _, p := range paths {
		n := root
		for _, step := range stepsOf(p) {
			n.paths = append(n.paths, p)
			if step == "[]" {
				if n.each == nil {
					n.each = &oracleNode{}
				}
				n = n.each
				continue
			}
			if n.members == nil {
				n.members = map[string]*oracleNode{}
			}
			if n.members[step[1:]] == nil {
				n.members[step[1:]] = &oracleNode{}
			}
			n = n.members[step[1:]]
		}
		n.leaf = true
		n.paths = append(n.paths, p)
	}
	return root
}

var errProblem = io.ErrUnexpectedEOF

// strictDecode decodes one document with every member in order; it reports a repeated decoded key, nesting over
// MaxDepth, or a decoder error, as a problem
func strictDecode(data []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeValue(dec, 1)
	if err != nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return v, true
}

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	if depth > MaxDepth {
		return nil, errProblem
	}
	if d == '[' {
		list := []any{}
		for dec.More() {
			v, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err := dec.Token()
		return list, err
	}
	obj := ordered{}
	seen := map[string]bool{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k := kt.(string)
		if seen[k] {
			return nil, errProblem
		}
		seen[k] = true
		v, err := decodeValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		obj = append(obj, member{k, v})
	}
	_, err = dec.Token()
	return obj, err
}

// loneSurrogate reports a \u escape inside a string that is half of a surrogate pair standing alone
func loneSurrogate(data []byte) bool {
	unit := func(i int) int {
		if i+6 > len(data) || data[i] != '\\' || data[i+1] != 'u' {
			return -1
		}
		n := 0
		for _, c := range data[i+2 : i+6] {
			n <<= 4
			switch {
			case c >= '0' && c <= '9':
				n |= int(c - '0')
			case c >= 'a' && c <= 'f':
				n |= int(c-'a') + 10
			case c >= 'A' && c <= 'F':
				n |= int(c-'A') + 10
			default:
				return -1
			}
		}
		return n
	}
	in := false
	for i := 0; i < len(data); i++ {
		switch {
		case !in && data[i] == '"':
			in = true
		case in && data[i] == '"':
			in = false
		case in && data[i] == '\\':
			u := unit(i)
			switch {
			case u >= 0xd800 && u <= 0xdbff:
				if low := unit(i + 6); low < 0xdc00 || low > 0xdfff {
					return true
				}
				i += 11
			case u >= 0xdc00 && u <= 0xdfff:
				return true
			default:
				i++
			}
		}
	}
	return false
}

// referenceProject is the projection of a decoded document: false on a value of the wrong type
func referenceProject(v any, n *oracleNode, missing map[string]bool) (any, bool) {
	if n.leaf {
		return v, true
	}
	if n.each != nil {
		list, ok := v.([]any)
		if !ok {
			return nil, false
		}
		out := []any{}
		for _, e := range list {
			p, ok := referenceProject(e, n.each, missing)
			if !ok {
				return nil, false
			}
			out = append(out, p)
		}
		return out, true
	}
	obj, ok := v.(ordered)
	if !ok {
		return nil, false
	}
	out := ordered{}
	present := map[string]bool{}
	for _, m := range obj {
		child := n.members[m.key]
		if child == nil {
			continue
		}
		present[m.key] = true
		p, ok := referenceProject(m.value, child, missing)
		if !ok {
			return nil, false
		}
		out = append(out, member{m.key, p})
	}
	for name, child := range n.members {
		if !present[name] {
			for _, p := range child.paths {
				missing[p] = true
			}
		}
	}
	return out, true
}

// keysWithin reports whether every member name at a projected object position of out is one the tree keeps
func keysWithin(v any, n *oracleNode) bool {
	if n.leaf {
		return true
	}
	if n.each != nil {
		for _, e := range v.([]any) {
			if !keysWithin(e, n.each) {
				return false
			}
		}
		return true
	}
	for _, m := range v.(ordered) {
		child := n.members[m.key]
		if child == nil || !keysWithin(m.value, child) {
			return false
		}
	}
	return true
}

// rawValue is a decoded value that keeps the text of every scalar token and member name as the reply wrote it
type rawValue struct {
	// kind is 'o', 'a' or 's'
	kind     byte
	text     string
	names    []string
	rawNames []string
	values   []*rawValue
}

// rawToken is encoding/json's next token and its text: InputOffset ends each token, and what lies between two
// tokens is whitespace and the `,` or `:` the decoder consumes
func rawToken(dec *json.Decoder, data []byte) (json.Token, string, error) {
	before := dec.InputOffset()
	tok, err := dec.Token()
	if err != nil {
		return nil, "", err
	}
	return tok, strings.TrimLeft(string(data[before:dec.InputOffset()]), " \t\r\n,:"), nil
}

func rawRead(dec *json.Decoder, data []byte) (*rawValue, error) {
	tok, text, err := rawToken(dec, data)
	if err != nil {
		return nil, err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return &rawValue{kind: 's', text: text}, nil
	}
	v := &rawValue{kind: 'a'}
	if d == '{' {
		v.kind = 'o'
	}
	for dec.More() {
		if v.kind == 'o' {
			name, text, err := rawToken(dec, data)
			if err != nil {
				return nil, err
			}
			v.names, v.rawNames = append(v.names, name.(string)), append(v.rawNames, text)
		}
		e, err := rawRead(dec, data)
		if err != nil {
			return nil, err
		}
		v.values = append(v.values, e)
	}
	_, err = dec.Token()
	return v, err
}

func rawDecode(data []byte) *rawValue {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := rawRead(dec, data)
	if err != nil {
		panic(err)
	}
	return v
}

func rawCompact(b *bytes.Buffer, v *rawValue) {
	switch v.kind {
	case 's':
		b.WriteString(v.text)
	case 'a':
		b.WriteByte('[')
		for i, e := range v.values {
			if i > 0 {
				b.WriteByte(',')
			}
			rawCompact(b, e)
		}
		b.WriteByte(']')
	default:
		b.WriteByte('{')
		for i, e := range v.values {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(v.rawNames[i] + ":")
			rawCompact(b, e)
		}
		b.WriteByte('}')
	}
}

// rawProject writes the projection byte for byte: structure, a kept member under its path's name, and every kept
// value as its tokens; false on a value of the wrong type
func rawProject(b *bytes.Buffer, v *rawValue, n *oracleNode) bool {
	switch {
	case n.leaf:
		rawCompact(b, v)
		return true
	case n.each != nil:
		if v.kind != 'a' {
			return false
		}
		b.WriteByte('[')
		for i, e := range v.values {
			if i > 0 {
				b.WriteByte(',')
			}
			if !rawProject(b, e, n.each) {
				return false
			}
		}
		b.WriteByte(']')
		return true
	}
	if v.kind != 'o' {
		return false
	}
	b.WriteByte('{')
	emitted := 0
	for i, name := range v.names {
		child := n.members[name]
		if child == nil {
			continue
		}
		if emitted > 0 {
			b.WriteByte(',')
		}
		emitted++
		b.WriteString(`"` + name + `":`)
		if !rawProject(b, v.values[i], child) {
			return false
		}
	}
	b.WriteByte('}')
	return true
}

// rawReference is the exact output for a reply strictDecode takes and the reference projects
func rawReference(data []byte, paths []string) []byte {
	var b bytes.Buffer
	if !rawProject(&b, rawDecode(data), oracleTree(paths)) {
		panic("type")
	}
	return b.Bytes()
}

var reasons = []string{ReasonSyntax, ReasonBOM, ReasonUTF8, ReasonSurrogate, ReasonNonFinite, ReasonTrailing, ReasonDepth,
	ReasonDuplicate, ReasonType}

// the differential test runs an independent projector over encoding/json's tokens; on input encoding/json takes, the two
// must agree on refusal and, when they accept, on the output and the missing paths
func FuzzProject(f *testing.F) {
	for _, s := range []string{widgets, `[{"id":1,"name":"x","z":2}]`, `{"a":{"b":1,"c":[1]},"d":null}`, `[[{"x":1}]]`,
		`{"a":[{"b":1},{"b":2,"c":3}]}`, `{"id":1,"id":2}`, `[{"\u0069d":1}]`, `[{"id":"\ud800"}]`, `[NaN]`, `[] x`,
		"\xef\xbb\xbf[]", `[{"k":1,"K":2}]`, nest(40, ""), `[{"a":[{"b":1,"c":2}],"tags":[1,{"x":2}]}]`, `{"a":{"b":{"c":1e400}}}`,
		`[null]`, `[{"id":1},null]`, `{"a":null}`, `[{"a":null}]`, `[{"id":"\udc00"}]`, `[{"\ud83d\ude00":"\ud83d"}]`,
		`{"x":` + nest(MaxDepth-1, "") + `}`, `{"x":` + nest(MaxDepth, "") + `}`, `[{"x":` + nest(MaxDepth-2, "1") + `}]`,
		`[{"x":` + nest(MaxDepth-1, "1") + `}]`} {
		for i := range pathSets {
			f.Add(uint8(i), []byte(s))
		}
	}
	for _, a := range attacks {
		for i := range pathSets {
			f.Add(uint8(i), []byte(strings.ReplaceAll(a.body, `"S"`, `"`+secret+`"`)))
		}
	}
	f.Fuzz(func(t *testing.T, sel uint8, data []byte) {
		paths := pathSets[int(sel)%len(pathSets)]
		s, err := Parse(paths)
		if err != nil {
			t.Fatal(err)
		}
		out, missing, perr := s.Project(data)
		valid := json.Valid(data)
		tree := oracleTree(paths)
		if perr != nil {
			if out != nil || missing != nil || !slices.Contains(reasons, perr.Reason) {
				t.Fatalf("%q %q %v", out, missing, perr)
			}
			switch perr.Reason {
			case ReasonBOM:
				if !bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) {
					t.Fatalf("bom without one: %q", data)
				}
				return
			case ReasonUTF8:
				if utf8.Valid(data) {
					t.Fatalf("utf8 on valid utf-8: %q", data)
				}
				return
			case ReasonSyntax, ReasonNonFinite, ReasonTrailing:
				if valid {
					t.Fatalf("%s on json encoding/json takes: %q", perr.Reason, data)
				}
				return
			}
			if !valid {
				return
			}
			v, ok := strictDecode(data)
			if !ok || loneSurrogate(data) {
				return
			}
			if _, ok := referenceProject(v, tree, map[string]bool{}); ok {
				t.Fatalf("refused %s, the reference takes it: %q", perr.Reason, data)
			}
			return
		}
		if !valid || !json.Valid(out) || bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) || loneSurrogate(data) {
			t.Fatalf("accepted %q as %q", data, out)
		}
		if len(out) > len(data) {
			t.Fatalf("output longer than the reply: %q %q", data, out)
		}
		v, ok := strictDecode(data)
		if !ok {
			t.Fatalf("accepted what the reference refuses: %q", data)
		}
		refMissing := map[string]bool{}
		want, ok := referenceProject(v, tree, refMissing)
		if !ok {
			t.Fatalf("accepted a type the reference refuses: %q", data)
		}
		got, ok := strictDecode(out)
		if !ok {
			t.Fatalf("output %q", out)
		}
		if !reflect.DeepEqual(got, want) || !keysWithin(got, tree) {
			t.Fatalf("%q: got %q, want %v", data, out, want)
		}
		if exact := rawReference(data, paths); !bytes.Equal(out, exact) {
			t.Fatalf("%q: got %q, the tokens make %q", data, out, exact)
		}
		var wantMissing []string
		for _, p := range paths {
			if refMissing[p] {
				wantMissing = append(wantMissing, p)
			}
		}
		if strings.Join(missing, "\n") != strings.Join(wantMissing, "\n") {
			t.Fatalf("%q: missing %q, want %q", data, missing, wantMissing)
		}
	})
}
