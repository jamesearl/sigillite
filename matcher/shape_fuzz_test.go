package matcher

import (
	"testing"

	"github.com/jamesearl/sigillite/projection"
)

// any body either is refused with a reason, or forwards a strict JSON body no longer than itself that matches
// again to the same bytes
func FuzzShapeMatch(f *testing.F) {
	for _, seed := range []string{
		minimalListen, "  " + minimalListen + "  ",
		`{"kind":"bulk","entries":[{"meta":{"artist":"\u00e9\u00e9","title":"\ud83d\ude00","note":"\u0000"}},{"at":0,"meta":{"artist":"b","title":"c","live":false,"ids":[]}}]}`,
		`{"kind":"bulk","entries":[{"at":0,"meta":{"artist":"é","title":"😀","ids":[],"note":null,"live":false}}]}`,
		`{"kind":"single","kind":"now"}`, `[]`, `null`, `{"kind":1}`, "\xef\xbb\xbf{}", `{"entries":[{"at":-0}]}`,
		`{"kind":"now","entries":[{"at":1e2,"meta":{"artist":"a","title":"b"}}]}`,
	} {
		f.Add([]byte(seed))
	}
	s := shape(f, listenShape, 8192)
	f.Fuzz(func(t *testing.T, body []byte) {
		out, fl := s.Match(body)
		if fl != nil {
			if out != nil || fl.Reason == "" || (fl.Status != 400 && fl.Status != 403) {
				t.Fatalf("%q: %q %+v", body, out, fl)
			}
			return
		}
		if len(out) > len(body) {
			t.Fatalf("%q: forwarded %d bytes from %d", body, len(out), len(body))
		}
		if err := projection.Check(out); err != nil {
			t.Fatalf("%q: forwarded %q fails the strict grammar: %v", body, out, err.Reason)
		}
		again, fl := s.Match(out)
		if fl != nil || string(again) != string(out) {
			t.Fatalf("%q: %q then %q %+v", body, out, again, fl)
		}
	})
}
