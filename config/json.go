package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"unicode/utf8"
)

const maxDepth = 32

var errJSON = errors.New("not valid json, repeats a key or nests too deep")

// decodeStrict parses exactly one JSON document into map[string]any, []any, string, json.Number, bool and nil.
// It refuses a byte order mark, invalid UTF-8, a \u escape of a lone surrogate (which encoding/json would turn
// into U+FFFD), a repeated object key, nesting deeper than 32 and anything after the document.
func decodeStrict(data []byte) (any, error) {
	if !utf8.Valid(data) || bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) {
		return nil, errJSON
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := readValue(dec, data, 0)
	if err != nil {
		return nil, errJSON
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errJSON
	}
	return v, nil
}

// nextToken reads the next token; a string token, the bytes since the last token, must hold no lone surrogate
func nextToken(dec *json.Decoder, data []byte) (json.Token, error) {
	start := dec.InputOffset()
	tok, err := dec.Token()
	if _, ok := tok.(string); ok && err == nil && loneSurrogate(data[start:dec.InputOffset()]) {
		return nil, errJSON
	}
	return tok, err
}

// loneSurrogate reports whether raw, a valid string token and the separators before it, holds a \u escape of a
// low surrogate, or of a high one without a \u escape of a low one right after it.
func loneSurrogate(raw []byte) bool {
	half := func(i int) uint64 {
		n, _ := strconv.ParseUint(string(raw[i:i+4]), 16, 32)
		return n
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if raw[i] != 'u' {
			continue
		}
		r := half(i + 1)
		i += 4
		switch {
		case r >= 0xdc00 && r <= 0xdfff:
			return true
		case r >= 0xd800 && r <= 0xdbff:
			if i+7 > len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return true
			}
			if low := half(i + 3); low < 0xdc00 || low > 0xdfff {
				return true
			}
			i += 6
		}
	}
	return false
}

func readValue(dec *json.Decoder, data []byte, depth int) (any, error) {
	if depth > maxDepth {
		return nil, errJSON
	}
	tok, err := nextToken(dec, data)
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		// at a value position the decoder yields only an opening delimiter
		if t == '{' {
			m := map[string]any{}
			for dec.More() {
				kt, err := nextToken(dec, data)
				if err != nil {
					return nil, err
				}
				k := kt.(string)
				if _, dup := m[k]; dup {
					return nil, errJSON
				}
				v, err := readValue(dec, data, depth+1)
				if err != nil {
					return nil, err
				}
				m[k] = v
			}
			_, err := dec.Token()
			return m, err
		}
		list := []any{}
		for dec.More() {
			v, err := readValue(dec, data, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err := dec.Token()
		return list, err
	default:
		return t, nil
	}
}
