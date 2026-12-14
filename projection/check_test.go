package projection

import "testing"

func TestCheck(t *testing.T) {
	for _, body := range []string{`{}`, `[]`, `"x"`, `0`, `-1.5e3`, `true`, `false`, `null`, ` {"a":[1,{"b":null}]} ` + "\n",
		`"\ud83d\ude00"`, nest(MaxDepth, "1")} {
		if err := Check([]byte(body)); err != nil {
			t.Errorf("%q: %+v", body, err)
		}
	}
}

func TestCheckReasons(t *testing.T) {
	for _, c := range []struct{ body, reason string }{
		{"", ReasonSyntax}, {`{"a":}`, ReasonSyntax}, {"\xef\xbb\xbf{}", ReasonBOM}, {"{\"a\":\"\xff\"}", ReasonUTF8},
		{`"\ud800"`, ReasonSurrogate}, {`{"a":NaN}`, ReasonNonFinite}, {`{} {}`, ReasonTrailing},
		{nest(MaxDepth+1, "1"), ReasonDepth}, {`{"a":1,"a":2}`, ReasonDuplicate},
	} {
		if err := Check([]byte(c.body)); err == nil || err.Reason != c.reason {
			t.Errorf("%q: %+v, want %s", c.body, err, c.reason)
		}
	}
}
