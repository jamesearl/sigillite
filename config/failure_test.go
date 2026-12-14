package config

import (
	"strings"
	"testing"
)

func TestUpstreamFailureValues(t *testing.T) {
	if p := mustLoad(t, newFixture()).Upstreams[0].Profile; p.UpstreamFailure != FailureReply {
		t.Errorf("default %v", p.UpstreamFailure)
	}
	for v, want := range map[string]FailureMode{"reply": FailureReply, "close": FailureClose} {
		f := newFixture()
		f.profile["upstream_failure"] = v
		if p := mustLoad(t, f).Upstreams[0].Profile; p.UpstreamFailure != want {
			t.Errorf("%s: %v", v, p.UpstreamFailure)
		}
	}
	for _, v := range []any{"Close", "drop", "", 1, nil} {
		f := newFixture()
		f.profile["upstream_failure"] = v
		if got := loadErr(t, f); !strings.Contains(got, "upstream_failure: want reply or close") {
			t.Errorf("%v: %q", v, got)
		}
	}
}
