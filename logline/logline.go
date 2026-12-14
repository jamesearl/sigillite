// Package logline writes one JSON object per line, with every string field scrubbed.
//
// Scrubbing redacts runs of 32 or more ASCII letters and digits (a consumer key is 64) and every 8-byte window
// of any loaded upstream key, then escapes each byte outside printable ASCII, and the backslash, as \xNN, so a
// field can neither carry a key nor break the line. Query names are logged only in a short name grammar.
package logline

import (
	"io"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Timestamp is the current UTC time as the log writes it, to the millisecond.
func Timestamp() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}

// Redacted replaces what the scrubber removes.
const Redacted = "<redacted>"

const (
	window   = 8
	minRun   = 32
	maxField = 256
	maxName  = 31
)

// Scrubber holds the windows of the upstream keys.
type Scrubber struct {
	mu      sync.RWMutex
	windows map[string]struct{}
}

// NewScrubber takes the upstream keys, each at least 8 bytes long.
func NewScrubber(keys []string) *Scrubber {
	s := &Scrubber{windows: map[string]struct{}{}}
	s.Add(keys)
	return s
}

// Add takes more upstream keys; the windows of earlier keys are kept.
func (s *Scrubber) Add(keys []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range keys {
		for i := 0; i+window <= len(k); i++ {
			s.windows[k[i:i+window]] = struct{}{}
		}
	}
}

func alnum(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// redact replaces each maximal span covered by a 32-run or a key window with Redacted.
func (s *Scrubber) redact(v string) string {
	n := len(v)
	marked := make([]bool, n)
	hit := false
	for i := 0; i < n; {
		if !alnum(v[i]) {
			i++
			continue
		}
		j := i
		for j < n && alnum(v[j]) {
			j++
		}
		if j-i >= minRun {
			for x := i; x < j; x++ {
				marked[x] = true
			}
			hit = true
		}
		i = j
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := 0; i+window <= n; i++ {
		if _, ok := s.windows[v[i:i+window]]; ok {
			for x := i; x < i+window; x++ {
				marked[x] = true
			}
			hit = true
		}
	}
	if !hit {
		return v
	}
	out := make([]byte, 0, n)
	for i := 0; i < n; i++ {
		if !marked[i] {
			out = append(out, v[i])
		} else if i == 0 || !marked[i-1] {
			out = append(out, Redacted...)
		}
	}
	return string(out)
}

func printable(v string) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= 0x20 && c <= 0x7e && c != '\\' {
			out = append(out, c)
		} else {
			out = append(out, '\\', 'x', hexdigits[c>>4], hexdigits[c&15])
		}
	}
	return string(out)
}

func capped(v string) string {
	if len(v) > maxField {
		return v[:maxField]
	}
	return v
}

// Path scrubs a request path: redacted, escaped, cut at 256 bytes.
func (s *Scrubber) Path(raw string) string {
	return capped(printable(s.redact(raw)))
}

// Text scrubs any other string field the same way.
func (s *Scrubber) Text(v string) string {
	return capped(printable(s.redact(v)))
}

// Names keeps each query name that is [A-Za-z][A-Za-z0-9_]{0,30} and holds no key window; others become
// Redacted.
func (s *Scrubber) Names(names []string) []string {
	if names == nil {
		return nil
	}
	out := make([]string, len(names))
	for i, n := range names {
		if nameOK(n) && s.redact(n) == n {
			out[i] = n
		} else {
			out[i] = Redacted
		}
	}
	return out
}

func nameOK(n string) bool {
	if len(n) < 1 || len(n) > maxName {
		return false
	}
	if !(n[0] >= 'a' && n[0] <= 'z' || n[0] >= 'A' && n[0] <= 'Z') {
		return false
	}
	for i := 1; i < len(n); i++ {
		if !alnum(n[i]) && n[i] != '_' {
			return false
		}
	}
	return true
}

type kind int

const (
	kindText kind = iota
	kindPath
	kindNames
	kindNull
	kindInt
	kindMs
	kindTexts
	kindCounts
)

type field struct {
	key    string
	kind   kind
	str    string
	names  []string
	num    int
	ms     float64
	counts map[string]int
}

// Record is an ordered set of fields; the Logger scrubs it as it writes.
type Record struct {
	fields []field
}

// New starts a record.
func New() *Record {
	return &Record{}
}

// Str adds a string field.
func (r *Record) Str(key, v string) *Record {
	r.fields = append(r.fields, field{key: key, kind: kindText, str: v})
	return r
}

// StrPtr adds a string field, null when v is nil.
func (r *Record) StrPtr(key string, v *string) *Record {
	if v == nil {
		return r.Null(key)
	}
	return r.Str(key, *v)
}

// Path adds a request path.
func (r *Record) Path(key, v string) *Record {
	r.fields = append(r.fields, field{key: key, kind: kindPath, str: v})
	return r
}

// Names adds query names, null when nil.
func (r *Record) Names(key string, v []string) *Record {
	if v == nil {
		return r.Null(key)
	}
	r.fields = append(r.fields, field{key: key, kind: kindNames, names: v})
	return r
}

// Strs adds a list of strings, each scrubbed as Text.
func (r *Record) Strs(key string, v []string) *Record {
	r.fields = append(r.fields, field{key: key, kind: kindTexts, names: v})
	return r
}

// Counts adds an object of counts by name. Names are scrubbed as Text, counts of names that scrub alike are
// summed, and the names are written sorted.
func (r *Record) Counts(key string, v map[string]int) *Record {
	r.fields = append(r.fields, field{key: key, kind: kindCounts, counts: v})
	return r
}

// Null adds a null field.
func (r *Record) Null(key string) *Record {
	r.fields = append(r.fields, field{key: key, kind: kindNull})
	return r
}

// Int adds an integer field.
func (r *Record) Int(key string, v int) *Record {
	r.fields = append(r.fields, field{key: key, kind: kindInt, num: v})
	return r
}

// IntPtr adds an integer field, null when v is nil.
func (r *Record) IntPtr(key string, v *int) *Record {
	if v == nil {
		return r.Null(key)
	}
	return r.Int(key, *v)
}

// Ms adds milliseconds with one decimal.
func (r *Record) Ms(key string, v float64) *Record {
	r.fields = append(r.fields, field{key: key, kind: kindMs, ms: v})
	return r
}

// Logger writes records, one line each, whole even under concurrent writers.
type Logger struct {
	mu    sync.Mutex
	w     io.Writer
	scrub *Scrubber
}

// NewLogger writes to w through s.
func NewLogger(w io.Writer, s *Scrubber) *Logger {
	return &Logger{w: w, scrub: s}
}

// Write encodes and writes one record. A failed write is dropped: the log has nowhere else to go.
func (l *Logger) Write(r *Record) {
	b := make([]byte, 0, 256)
	b = append(b, '{')
	for i, f := range r.fields {
		if i > 0 {
			b = append(b, ',')
		}
		b = appendString(b, f.key)
		b = append(b, ':')
		switch f.kind {
		case kindText:
			b = appendString(b, l.scrub.Text(f.str))
		case kindPath:
			b = appendString(b, l.scrub.Path(f.str))
		case kindNames:
			b = append(b, '[')
			for j, n := range l.scrub.Names(f.names) {
				if j > 0 {
					b = append(b, ',')
				}
				b = appendString(b, n)
			}
			b = append(b, ']')
		case kindTexts:
			b = append(b, '[')
			for j, n := range f.names {
				if j > 0 {
					b = append(b, ',')
				}
				b = appendString(b, l.scrub.Text(n))
			}
			b = append(b, ']')
		case kindCounts:
			scrubbed := map[string]int{}
			for name, n := range f.counts {
				scrubbed[l.scrub.Text(name)] += n
			}
			b = append(b, '{')
			for j, name := range slices.Sorted(maps.Keys(scrubbed)) {
				if j > 0 {
					b = append(b, ',')
				}
				b = appendString(b, name)
				b = append(b, ':')
				b = strconv.AppendInt(b, int64(scrubbed[name]), 10)
			}
			b = append(b, '}')
		case kindNull:
			b = append(b, "null"...)
		case kindInt:
			b = strconv.AppendInt(b, int64(f.num), 10)
		case kindMs:
			b = strconv.AppendFloat(b, f.ms, 'f', 1, 64)
		}
	}
	b = append(b, '}', '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	l.w.Write(b)
}

// appendString writes a JSON string. Scrubbed values are printable ASCII, so only `"` and `\` need escapes.
func appendString(b []byte, s string) []byte {
	b = append(b, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' || c == '\\' {
			b = append(b, '\\')
		}
		b = append(b, c)
	}
	return append(b, '"')
}
