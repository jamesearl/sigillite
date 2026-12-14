package query

import (
	"strings"
	"testing"
)

// with several faults in one query the earliest check decides, whichever part carries each fault and wherever
// it stands
func TestCheckOrder(t *testing.T) {
	// 200 raw colons rebuild to 600 bytes, over the cap on their own
	long := strings.Repeat(":", 200)
	runChecks(t, example(t, true), []checkCase{
		{raw: "label=%G1&", has: true, status: 400, reason: "query_syntax"},
		{raw: "other=1&&label=%G1", has: true, status: 400, reason: "query_syntax"},
		{raw: "page=1&page=1&=x", has: true, status: 400, reason: "query_syntax"},
		{raw: "label=" + long + "&flag", has: true, status: 400, reason: "query_syntax"},
		{raw: dates + "&label=%G1&label=x", has: true, status: 400, reason: "query_dup"},
		{raw: "other=1&" + dates + "&page=1&page=1", has: true, status: 400, reason: "query_dup"},
		{raw: "page=1&PAGE=2", has: true, status: 400, reason: "query_dup"},
		{raw: "label=%00&" + dates + "&other=1", has: true, status: 403, reason: "query"},
		{raw: "size=99&label=%00", has: true, status: 400, reason: "query_encoding"},
		{raw: "label=%G1", has: true, status: 400, reason: "query_encoding"},
		{raw: "flag=%C0%AF&size=0", has: true, status: 400, reason: "query_encoding"},
		// size is last: a value the pattern refuses is 403 however long
		{raw: dates + "&size=" + strings.Repeat("9", 500), has: true, status: 403, reason: "query"},
		{raw: "label=" + long, has: true, status: 403, reason: "query"},
		// start sorts after label, so the rebuilt part is already over the cap when its absence is found
		{raw: end + "&label=" + long, has: true, status: 403, reason: "query"},
		{raw: dates + "&label=" + long, has: true, status: 400, reason: "query_size"},
	})
}
