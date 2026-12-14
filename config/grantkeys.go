package config

import "fmt"

const maxKeyN = 9999

// ValidID reports whether s is an upstream or consumer id: [a-z0-9-]{1,24}.
func ValidID(s string) bool { return shortIDRE.MatchString(s) }

// KeyEntry is one key of a grant as the config writes it.
type KeyEntry struct {
	N          int
	DigestFile string
	Retired    bool
}

// LoadGrantKeys reads the key entries of consumer's grant on upstream from the config at path, on the grammar of
// Load, and reads no other file, so it runs where the profiles and secret files the config names are absent. A
// grant with digest_file holds key 1. Its keys list may be empty here, a grant written before its first key, which
// Load refuses until an entry is added. Only the upstream ids, the grants' consumers and the grant's keys are
// checked; sigillite check checks the rest.
func LoadGrantKeys(path string, read Reader, upstream, consumer string) ([]KeyEntry, error) {
	data, err := read(path)
	if err != nil {
		return nil, fail("config file unreadable")
	}
	v, err := decodeStrict(data)
	if err != nil {
		return nil, fail("config: %v", err)
	}
	top, ok := v.(map[string]any)
	if !ok {
		return nil, fail("config: want an object")
	}
	ups, err := list(top["upstreams"], "upstreams")
	if err != nil {
		return nil, err
	}
	for i, raw := range ups {
		where := fmt.Sprintf("upstreams[%d]", i)
		m, ok := raw.(map[string]any)
		if !ok {
			return nil, fail("%s: want an object", where)
		}
		id, err := matching(m["id"], shortIDRE, where+".id")
		if err != nil {
			return nil, err
		}
		if id != upstream {
			continue
		}
		grants, err := anyList(m["grants"], "upstream "+id+".grants")
		if err != nil {
			return nil, err
		}
		for j, g := range grants {
			at := fmt.Sprintf("upstream %s.grants[%d]", id, j)
			gm, ok := g.(map[string]any)
			if !ok {
				return nil, fail("%s: want an object", at)
			}
			c, err := matching(gm["consumer"], shortIDRE, at+".consumer")
			if err != nil {
				return nil, err
			}
			if c == consumer {
				return keyEntries(gm, at+" ("+c+")")
			}
		}
		return nil, fail("upstream %s: no grant for consumer %s", id, consumer)
	}
	return nil, fail("upstream %s: not in the config", upstream)
}

// keyEntries reads a grant's digest_file or keys as grantKeys does, without reading the files.
func keyEntries(m map[string]any, where string) ([]KeyEntry, error) {
	file, hasFile := m["digest_file"]
	entries, hasKeys := m["keys"]
	if hasFile == hasKeys {
		return nil, fail("%s: want exactly one of digest_file and keys", where)
	}
	if hasFile {
		p, err := absPath(file, where+".digest_file")
		if err != nil {
			return nil, err
		}
		return []KeyEntry{{N: 1, DigestFile: p}}, nil
	}
	l, err := anyList(entries, where+".keys")
	if err != nil {
		return nil, err
	}
	if len(l) > 2 {
		return nil, fail("%s.keys: at most two keys", where)
	}
	out := []KeyEntry{}
	for i, e := range l {
		at := fmt.Sprintf("%s.keys[%d]", where, i)
		em, err := fields(e, at, []string{"n", "digest_file"}, []string{"retired"})
		if err != nil {
			return nil, err
		}
		k := KeyEntry{}
		if k.N, err = integer(em["n"], at+".n", 1, maxKeyN); err != nil {
			return nil, err
		}
		if len(out) == 1 && out[0].N == k.N {
			return nil, fail("%s.n: %d used twice", at, k.N)
		}
		if k.DigestFile, err = absPath(em["digest_file"], at+".digest_file"); err != nil {
			return nil, err
		}
		if r, ok := em["retired"]; ok {
			if k.Retired, ok = r.(bool); !ok {
				return nil, fail("%s.retired: want true or false", at)
			}
		}
		out = append(out, k)
	}
	return out, nil
}

// NextKeyN is the n a new key of a grant holding entries takes: one past the highest, so a grant's labels only
// grow. A grant holding two keys takes no third, nor does one whose highest n is maxKeyN.
func NextKeyN(entries []KeyEntry) (int, error) {
	if len(entries) >= 2 {
		return 0, fail("the grant holds two keys, the most it takes; remove the old one before making another")
	}
	high := 0
	for _, e := range entries {
		high = max(high, e.N)
	}
	if high == maxKeyN {
		return 0, fail("n %d is the highest n a key takes; renumber the grant's key below it", maxKeyN)
	}
	return high + 1, nil
}
