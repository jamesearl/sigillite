// Package body frames and reads a request body.
//
// Only a route with a body matcher takes a body. A request to such a route must declare exactly one
// Content-Length, written as a canonical decimal (no sign, no leading zero, no whitespace) from 1 to MaxLength,
// and carry no Transfer-Encoding and no Expect field; a client waiting for 100 Continue is answered 417 at once.
// Any other request carries no body: a Content-Length other than one "0", or any Transfer-Encoding, is refused.
//
// The body is read to its declared length and no further, into a buffer of exactly that length; whatever follows
// on the connection is never read as a request.
package body

import (
	"errors"
	"io"
	"net"
)

// MaxLength caps a declared Content-Length; a route may lower it.
const MaxLength = 8192

// The reasons a body is refused.
const (
	// ReasonFraming is a Transfer-Encoding, or more than one Content-Length.
	ReasonFraming = "body_framing"
	// ReasonLength is a Content-Length missing, zero or off the canonical grammar.
	ReasonLength = "body_length"
	// ReasonTooLarge is a Content-Length over MaxLength or the route's own limit.
	ReasonTooLarge = "body_too_large"
	// ReasonExpect is any Expect field (417).
	ReasonExpect = "expect"
	// ReasonTimeout is the deadline passing before the declared length arrived.
	ReasonTimeout = "body_timeout"
	// ReasonShort is the stream ending, or failing, before the declared length arrived.
	ReasonShort = "body_short"
)

// Failure is a refused body: its status and log reason.
type Failure struct {
	Status int
	Reason string
}

// Present reports whether a head carries a body: a Content-Length other than exactly one "0", or any
// Transfer-Encoding. values are a head's field values by name, without case.
func Present(values func(name string) []string) bool {
	lengths := values("Content-Length")
	return len(values("Transfer-Encoding")) > 0 || !(len(lengths) == 0 || len(lengths) == 1 && lengths[0] == "0")
}

// Framing checks the head of a request to a route that takes a body and returns its declared length.
func Framing(values func(name string) []string) (int, *Failure) {
	refuse := func(status int, reason string) (int, *Failure) {
		return 0, &Failure{Status: status, Reason: reason}
	}
	lengths := values("Content-Length")
	switch {
	case len(values("Transfer-Encoding")) > 0 || len(lengths) > 1:
		return refuse(400, ReasonFraming)
	case len(lengths) == 0:
		return refuse(400, ReasonLength)
	}
	v := lengths[0]
	if v == "" || v[0] == '0' {
		return refuse(400, ReasonLength)
	}
	n := 0
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return refuse(400, ReasonLength)
		}
		// past the cap the value only has to stay over it
		n = min(n*10+int(v[i]-'0'), MaxLength+1)
	}
	if n > MaxLength {
		return refuse(400, ReasonTooLarge)
	}
	if len(values("Expect")) > 0 {
		return refuse(417, ReasonExpect)
	}
	return n, nil
}

// Read reads exactly n bytes from r: a deadline passing first is ReasonTimeout, an end or any other
// error first is ReasonShort.
func Read(r io.Reader, n int) ([]byte, *Failure) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, &Failure{Status: 400, Reason: ReasonTimeout}
		}
		return nil, &Failure{Status: 400, Reason: ReasonShort}
	}
	return buf, nil
}
