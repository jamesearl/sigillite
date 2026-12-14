// Package credential reads a consumer's token from a request and builds the upstream's credential.
//
// Inbound, a profile picks one form; every form wants the token as 64 lowercase hex and refuses a header sent
// twice (400 dup_auth), an absent credential (401 no_token) and anything off its grammar (401 bad_token):
//   - header: one header whose value is the token, or `<scheme> <token>` with the scheme without ASCII case and
//     exactly one space.
//   - scheme_params: one header holding `<scheme> Name="value", Name="value"`: the scheme without ASCII case,
//     names [A-Za-z]+ that do not repeat (without case), values of printable ASCII without `"` or `\`, nothing
//     left over, and exactly one parameter named exactly as configured whose value is the token.
//   - query: one query parameter, its name without ASCII case, whose value is the token. The parameter is
//     removed from the query before any rule sees it and is never forwarded (a last resort).
//   - basic: `Authorization: Basic <base64>` in canonical padded base64 (no whitespace, no newline, zero padding
//     bits), split at the first `:`; the password is the token and the user is checked against the grant.
//
// Outbound, a template renders the upstream key into a header value.
package credential

import (
	"encoding/base64"
	"errors"
	"strings"

	"github.com/jamesearl/sigillite/httphead"
	"github.com/jamesearl/sigillite/query"
)

// TokenLen is the length of a consumer token: 64 lowercase hex characters.
const TokenLen = 64

// Failure is a refusal: its status and log reason.
type Failure struct {
	Status int
	Reason string
}

// ValidToken reports whether s is 64 lowercase hex characters.
func ValidToken(s string) bool {
	if len(s) != TokenLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// The inbound forms.
const (
	FormHeader       = "header"
	FormSchemeParams = "scheme_params"
	FormQuery        = "query"
	FormBasic        = "basic"
)

// Inbound is a profile's inbound form: Header for every form but query, Scheme for header (optional),
// scheme_params and basic, Param for scheme_params and query.
type Inbound struct {
	Form   string
	Header string
	Scheme string
	Param  string
}

// Presented is what a request carries: the token, the user of the basic form, and the query once the query
// form's parameter is removed (as it came for the other forms).
type Presented struct {
	Token    string
	User     string
	HasUser  bool
	Query    string
	HasQuery bool
}

// Extract reads the form's credential; values gives a header's values.
func (in Inbound) Extract(values func(name string) []string, query string, hasQuery bool) (Presented, *Failure) {
	p := Presented{Query: query, HasQuery: hasQuery}
	var f *Failure
	switch in.Form {
	case FormHeader:
		p.Token, f = HeaderToken(values(in.Header), in.Scheme)
	case FormSchemeParams:
		p.Token, f = SchemeParams{Header: in.Header, Scheme: in.Scheme, Param: in.Param}.Extract(values(in.Header))
	case FormQuery:
		p.Token, p.Query, p.HasQuery, f = QueryToken(query, hasQuery, in.Param)
	case FormBasic:
		p.User, p.Token, f = Basic(values(in.Header))
		p.HasUser = f == nil
	}
	return p, f
}

// HeaderToken is the header form: one value, the token itself or, with a scheme, `<scheme> <token>`.
func HeaderToken(values []string, scheme string) (string, *Failure) {
	if f := single(values); f != nil {
		return "", f
	}
	v := values[0]
	if scheme != "" {
		s, rest, ok := strings.Cut(v, " ")
		if !ok || !httphead.EqualFold(s, scheme) {
			return "", &Failure{401, "bad_token"}
		}
		v = rest
	}
	if !ValidToken(v) {
		return "", &Failure{401, "bad_token"}
	}
	return v, nil
}

func single(values []string) *Failure {
	if len(values) == 0 {
		return &Failure{401, "no_token"}
	}
	if len(values) > 1 {
		return &Failure{400, "dup_auth"}
	}
	return nil
}

// QueryToken is the query form: the one `&`-separated part whose name is param without ASCII case. It returns
// the token and the query with that part removed, the other parts kept in order and byte for byte.
func QueryToken(query string, hasQuery bool, param string) (token, rest string, restHasQuery bool, f *Failure) {
	if !hasQuery {
		return "", "", false, &Failure{401, "no_token"}
	}
	var kept []string
	found := 0
	for _, part := range strings.Split(query, "&") {
		name, value, _ := strings.Cut(part, "=")
		if httphead.EqualFold(name, param) {
			found++
			token = value
			continue
		}
		kept = append(kept, part)
	}
	switch {
	case found == 0:
		return "", "", false, &Failure{401, "no_token"}
	case found > 1:
		return "", "", false, &Failure{400, "dup_auth"}
	case !ValidToken(token):
		return "", "", false, &Failure{401, "bad_token"}
	}
	return token, strings.Join(kept, "&"), len(kept) > 0, nil
}

// Basic is the basic form: the user and the token of `Basic <base64(user:token)>`.
func Basic(values []string) (user, token string, f *Failure) {
	if f := single(values); f != nil {
		return "", "", f
	}
	bad := &Failure{401, "bad_token"}
	scheme, encoded, ok := strings.Cut(values[0], " ")
	if !ok || !httphead.EqualFold(scheme, "Basic") {
		return "", "", bad
	}
	// the decoder skips CR and LF and drops padding bits; only the canonical encoding of the decoded bytes passes
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != encoded {
		return "", "", bad
	}
	user, token, ok = strings.Cut(string(decoded), ":")
	if !ok || !ValidToken(token) {
		return "", "", bad
	}
	return user, token, nil
}

// SchemeParams is the scheme_params inbound form.
type SchemeParams struct {
	Header string
	Scheme string
	Param  string
}

// Extract reads the token from every value of the form's header: none is 401 no_token, more than one 400
// dup_auth, a value off the grammar 401 bad_token.
func (s SchemeParams) Extract(values []string) (string, *Failure) {
	if len(values) == 0 {
		return "", &Failure{401, "no_token"}
	}
	if len(values) > 1 {
		return "", &Failure{400, "dup_auth"}
	}
	bad := &Failure{401, "bad_token"}
	scheme, params, _ := strings.Cut(values[0], " ")
	if !httphead.EqualFold(scheme, s.Scheme) {
		return "", bad
	}
	pairs, ok := ParseParams(params)
	if !ok {
		return "", bad
	}
	seen := make(map[string]bool, len(pairs))
	token, found := "", 0
	for _, p := range pairs {
		lower := strings.ToLower(p[0])
		if seen[lower] {
			return "", bad
		}
		seen[lower] = true
		if p[0] == s.Param {
			token, found = p[1], found+1
		}
	}
	if found != 1 || !ValidToken(token) {
		return "", bad
	}
	return token, nil
}

// ParseParams splits `Name="value"` pairs joined by ", ", the whole string and nothing else.
func ParseParams(s string) ([][2]string, bool) {
	var pairs [][2]string
	i := 0
	for {
		start := i
		for i < len(s) && (s[i] >= 'A' && s[i] <= 'Z' || s[i] >= 'a' && s[i] <= 'z') {
			i++
		}
		if i == start || i+1 >= len(s) || s[i] != '=' || s[i+1] != '"' {
			return nil, false
		}
		name := s[start:i]
		i += 2
		vstart := i
		for i < len(s) && valueByte(s[i]) {
			i++
		}
		if i >= len(s) || s[i] != '"' {
			return nil, false
		}
		pairs = append(pairs, [2]string{name, s[vstart:i]})
		i++
		if i == len(s) {
			return pairs, true
		}
		if !strings.HasPrefix(s[i:], ", ") {
			return nil, false
		}
		i += 2
	}
}

func valueByte(c byte) bool {
	return c >= 0x20 && c <= 0x7e && c != '"' && c != '\\'
}

// Refuse holds the credential forms a profile refuses: header names and query names, each compared without
// ASCII case and reported by the name the profile gives.
type Refuse struct {
	headers []string
	query   map[string]string
}

// NewRefuse validates the lists: header names are tokens, query names [A-Za-z0-9_.-]+, no name twice.
func NewRefuse(headers, query []string) (Refuse, error) {
	r := Refuse{query: map[string]string{}}
	seen := map[string]bool{}
	for _, h := range headers {
		if !Token(h) {
			return Refuse{}, errors.New("refused header name is not a token")
		}
		if seen[strings.ToLower(h)] {
			return Refuse{}, errors.New("refused header listed twice")
		}
		seen[strings.ToLower(h)] = true
		r.headers = append(r.headers, h)
	}
	for _, q := range query {
		if !queryName(q) {
			return Refuse{}, errors.New("refused query name off grammar")
		}
		if _, dup := r.query[strings.ToLower(q)]; dup {
			return Refuse{}, errors.New("refused query name listed twice")
		}
		r.query[strings.ToLower(q)] = q
	}
	return r, nil
}

// Form is the first refused form a request carries: a refused header the request has, in profile order, then
// the first query name that is refused.
func (r Refuse) Form(has func(name string) bool, queryNames []string) (string, bool) {
	for _, h := range r.headers {
		if has(h) {
			return h, true
		}
	}
	for _, q := range queryNames {
		if name, ok := r.query[strings.ToLower(q)]; ok {
			return name, true
		}
	}
	return "", false
}

func queryName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// Token reports whether s is an HTTP token, the grammar of header names.
func Token(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			return false
		}
	}
	return true
}

// reserved are the headers the gateway writes itself and the hop-by-hop and framing ones; Proxy-* is too.
var reserved = []string{"Host", "Accept", "Accept-Encoding", "Connection", "Content-Length", "Content-Type", "Keep-Alive", "TE",
	"Trailer", "Transfer-Encoding", "Upgrade"}

// ReservedHeader reports whether an outbound credential may not use name: a header the gateway writes, a
// hop-by-hop or framing header, or any Proxy-* header, without ASCII case.
func ReservedHeader(name string) bool {
	for _, r := range reserved {
		if httphead.EqualFold(name, r) {
			return true
		}
	}
	return len(name) >= 6 && httphead.EqualFold(name[:6], "Proxy-")
}

// QueryValue percent-encodes every byte of s but A-Z a-z 0-9 - . _ ~, as the canonical query does.
func QueryValue(s string) string {
	return query.Encode(s)
}

// QueryName reports whether s is a query parameter name a profile may configure: [A-Za-z0-9_.-]+.
func QueryName(s string) bool {
	return queryName(s)
}

// Template is an outbound header value with the placeholders {key}, exactly once, and {consumer}.
type Template struct {
	parts []part
}

type part struct {
	kind int
	text string
}

const (
	literal = iota
	keyPart
	consumerPart
)

// ParseTemplate validates a template: printable ASCII, `{key}` exactly once, `{consumer}` any number of times,
// no other brace.
func ParseTemplate(s string) (Template, error) {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return Template{}, errors.New("template is not printable ASCII")
		}
	}
	var t Template
	keys := 0
	rest := s
	for rest != "" {
		i := strings.IndexAny(rest, "{}")
		if i < 0 {
			t.parts = append(t.parts, part{literal, rest})
			break
		}
		if i > 0 {
			t.parts = append(t.parts, part{literal, rest[:i]})
		}
		rest = rest[i:]
		switch {
		case strings.HasPrefix(rest, "{key}"):
			keys++
			t.parts = append(t.parts, part{kind: keyPart})
			rest = rest[len("{key}"):]
		case strings.HasPrefix(rest, "{consumer}"):
			t.parts = append(t.parts, part{kind: consumerPart})
			rest = rest[len("{consumer}"):]
		default:
			return Template{}, errors.New("template has an unknown placeholder or a stray brace")
		}
	}
	if keys != 1 {
		return Template{}, errors.New("template needs {key} exactly once")
	}
	return t, nil
}

// Render fills the placeholders.
func (t Template) Render(consumer, key string) string {
	var b strings.Builder
	for _, p := range t.parts {
		switch p.kind {
		case keyPart:
			b.WriteString(key)
		case consumerPart:
			b.WriteString(consumer)
		default:
			b.WriteString(p.text)
		}
	}
	return b.String()
}
