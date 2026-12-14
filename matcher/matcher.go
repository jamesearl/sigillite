// Package matcher holds the two body matchers a route can use, graphql_documents and json_shape. A matcher
// refuses a body or returns the body the gateway forwards in its place.
//
// Their grammar is on the Profiles page at https://jamesearl.github.io/sigillite/.
package matcher

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jamesearl/sigillite/httphead"
	"github.com/jamesearl/sigillite/projection"
)

// MaxDocuments caps a graphql_documents list.
const MaxDocuments = 64

// The reasons a body is refused; a strict JSON fault is body_ and projection's reason without its prefix, for
// example body_duplicate_key.
const (
	// ReasonContentType is a Content-Type outside the matcher's media types (400).
	ReasonContentType = "body_content_type"
	// ReasonType is a value of the wrong JSON type: for documents a top level other than an object or a query
	// other than a string; for a shape a value off its type, null where it is not nullable, or a number that is
	// not a canonical integer where an integer is wanted (400).
	ReasonType = "body_type"
	// ReasonKeys is an object missing a member it needs or holding one it does not declare (403).
	ReasonKeys = "body_keys"
	// ReasonDocument is a query that is none of the documents (403).
	ReasonDocument = "body_document"
	// ReasonValue is a shape's value outside its bounds: a length, an enum, a pattern, a range or an item
	// count (403).
	ReasonValue = "body_value"
)

// Failure is a refused body: its status and log reason.
type Failure struct {
	Status int
	Reason string
}

// Matcher checks one route's request bodies.
type Matcher interface {
	// Media checks the request's Content-Type values, before the body is read.
	Media(values []string) *Failure
	// Match checks a body and returns the body to forward in its place.
	Match(body []byte) ([]byte, *Failure)
	// ContentType is the forwarded body's media type.
	ContentType() string
}

// Documents is a graphql_documents matcher.
type Documents struct {
	forward map[string][]byte
}

// NewDocuments builds the matcher for 1 to MaxDocuments distinct, non-empty, valid UTF-8 documents, each with a
// shortest body of at most maxBytes.
func NewDocuments(documents []string, maxBytes int) (*Documents, error) {
	if len(documents) < 1 || len(documents) > MaxDocuments {
		return nil, fmt.Errorf("want 1 to %d documents", MaxDocuments)
	}
	d := &Documents{forward: map[string][]byte{}}
	for i, doc := range documents {
		switch body := forwardBody(doc); {
		case doc == "":
			return nil, fmt.Errorf("document %d: empty", i)
		case !utf8.ValidString(doc):
			return nil, fmt.Errorf("document %d: not valid UTF-8", i)
		case d.forward[doc] != nil:
			return nil, fmt.Errorf("document %d: listed twice", i)
		case len(body) > maxBytes:
			return nil, fmt.Errorf("document %d: its shortest body is %d bytes, over the limit of %d", i, len(body), maxBytes)
		default:
			d.forward[doc] = body
		}
	}
	return d, nil
}

// forwardBody is {"query":<doc>} with only the escapes JSON requires.
func forwardBody(doc string) []byte {
	return append(appendString([]byte(`{"query":`), doc), '}')
}

// appendString appends s as a JSON string with only the escapes JSON requires.
func appendString(b []byte, s string) []byte {
	const hex = "0123456789abcdef"
	b = append(b, '"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"' || c == '\\':
			b = append(b, '\\', c)
		case c == '\b':
			b = append(b, `\b`...)
		case c == '\f':
			b = append(b, `\f`...)
		case c == '\n':
			b = append(b, `\n`...)
		case c == '\r':
			b = append(b, `\r`...)
		case c == '\t':
			b = append(b, `\t`...)
		case c < 0x20:
			b = append(b, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
		default:
			b = append(b, c)
		}
	}
	return append(b, '"')
}

// ContentType is application/json.
func (d *Documents) ContentType() string { return "application/json" }

// Media takes one application/json, optionally with charset=utf-8.
func (d *Documents) Media(values []string) *Failure { return jsonMediaType(values) }

// jsonMediaType takes one application/json, optionally with charset=utf-8.
func jsonMediaType(values []string) *Failure {
	const media = "application/json"
	refused := &Failure{Status: 400, Reason: ReasonContentType}
	if len(values) != 1 || len(values[0]) < len(media) || !httphead.EqualFold(values[0][:len(media)], media) {
		return refused
	}
	rest := values[0][len(media):]
	if rest == "" {
		return nil
	}
	param, ok := strings.CutPrefix(strings.TrimLeft(rest, " \t"), ";")
	if !ok || !httphead.EqualFold(strings.TrimLeft(param, " \t"), "charset=utf-8") {
		return refused
	}
	return nil
}

// Match returns the forwarded body of the document the request's query names.
func (d *Documents) Match(body []byte) ([]byte, *Failure) {
	if err := projection.Check(body); err != nil {
		return nil, &Failure{Status: 400, Reason: "body_" + strings.TrimPrefix(err.Reason, "projection_")}
	}
	if bytes.TrimLeft(body, " \t\r\n")[0] != '{' {
		return nil, &Failure{Status: 400, Reason: ReasonType}
	}
	// the strict check passed and the top level is an object, so neither decode can fail
	var members map[string]json.RawMessage
	json.Unmarshal(body, &members)
	raw, ok := members["query"]
	if !ok || len(members) != 1 {
		return nil, &Failure{Status: 403, Reason: ReasonKeys}
	}
	if raw[0] != '"' {
		return nil, &Failure{Status: 400, Reason: ReasonType}
	}
	var doc string
	json.Unmarshal(raw, &doc)
	if fwd, ok := d.forward[doc]; ok {
		return fwd, nil
	}
	return nil, &Failure{Status: 403, Reason: ReasonDocument}
}
