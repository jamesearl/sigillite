package config

import (
	"fmt"
	"strings"
	"testing"
)

func connFixture(n int) *fixture {
	f := newFixture()
	ups := f.cfg["upstreams"].([]any)
	for i := 1; i < n; i++ {
		consumer := fmt.Sprintf("consumer-%d", i)
		ups = append(ups, map[string]any{"id": fmt.Sprintf("upstream-%d", i), "profile": "example", "listen_port": 8096 + i,
			"target": map[string]any{"host": "other.example.test", "port": 80}, "key_file": keyPath,
			"grants": []any{grant(consumer, "sessions")}})
		f.keys[consumer] = sha(fmt.Sprintf("sigillite throwaway connection key %d", i))
	}
	f.cfg["upstreams"] = ups
	return f
}

func caps(inst *Instance) string {
	var out []string
	for _, u := range inst.Upstreams {
		out = append(out, fmt.Sprint(u.MaxConnections))
	}
	return strings.Join(out, ",")
}

func TestConnectionShares(t *testing.T) {
	for _, c := range []struct {
		n     int
		total any
		set   map[int]int
		want  string
	}{
		{1, nil, nil, "16"}, {1, 1, nil, "1"}, {1, 3, nil, "3"}, {1, 4096, nil, "4096"},
		{2, nil, nil, "8,8"}, {3, nil, nil, "5,5,5"}, {16, nil, nil, strings.Repeat("1,", 15) + "1"}, {2, 3, nil, "1,1"},
		{2, nil, map[int]int{0: 10}, "10,6"},
		{3, nil, map[int]int{1: 10}, "3,10,3"},
		{3, nil, map[int]int{0: 4, 2: 4}, "4,8,4"},
		{3, nil, map[int]int{0: 14}, "14,1,1"},
		{2, nil, map[int]int{0: 8, 1: 8}, "8,8"},
		{2, 20, map[int]int{0: 2, 1: 3}, "2,3"},
		{1, 4096, map[int]int{0: 4096}, "4096"},
		{1, nil, map[int]int{0: 1}, "1"},
		{2, 6, map[int]int{0: 2}, "2,4"},
	} {
		f := connFixture(c.n)
		total := 16
		if c.total != nil {
			f.cfg["max_connections"] = c.total
			total = c.total.(int)
		}
		for i, v := range c.set {
			f.upstream(i)["max_connections"] = v
		}
		if inst := mustLoad(t, f); caps(inst) != c.want || inst.MaxConnections != total {
			t.Errorf("%d upstreams, total %v, set %v: caps %s, want %s; total %d", c.n, c.total, c.set, caps(inst), c.want, inst.MaxConnections)
		}
	}
}

func TestConnectionsOverTotal(t *testing.T) {
	for _, c := range []struct {
		n   int
		set map[int]int
	}{
		{1, map[int]int{0: 17}}, {2, map[int]int{0: 8, 1: 9}}, {2, map[int]int{0: 16}}, {3, map[int]int{0: 15}}, {17, nil},
	} {
		f := connFixture(c.n)
		for i, v := range c.set {
			f.upstream(i)["max_connections"] = v
		}
		if _, err := f.load(); err == nil || !strings.Contains(err.Error(), "max_connections") {
			t.Errorf("%d upstreams, set %v: %v", c.n, c.set, err)
		}
	}
}

func TestConnectionsPerPeerLimit(t *testing.T) {
	for _, c := range []struct {
		n     int
		total any
		cap   any
		peer  int
	}{
		{1, nil, nil, 1}, {1, nil, nil, 16}, {2, nil, nil, 8}, {2, nil, 3, 3}, {1, 4096, nil, 4096},
	} {
		f := connFixture(c.n)
		if c.total != nil {
			f.cfg["max_connections"] = c.total
		}
		if c.cap != nil {
			f.upstream(0)["max_connections"] = c.cap
		}
		f.upstream(0)["max_connections_per_peer"] = c.peer
		inst := mustLoad(t, f)
		if got := inst.Upstreams[0].MaxPerPeer; got != c.peer {
			t.Errorf("%+v: %d", c, got)
		}
		for _, u := range inst.Upstreams[1:] {
			if u.MaxPerPeer != 0 {
				t.Errorf("%+v: %s took %d", c, u.ID, u.MaxPerPeer)
			}
		}
	}
}

func TestConnectionsPerPeerRefusals(t *testing.T) {
	for _, c := range []struct {
		n    int
		cap  any
		peer any
	}{
		{1, nil, 17}, {2, nil, 9}, {2, 3, 4}, {1, nil, 0}, {1, nil, "2"}, {1, nil, nil},
	} {
		f := connFixture(c.n)
		if c.cap != nil {
			f.upstream(0)["max_connections"] = c.cap
		}
		f.upstream(0)["max_connections_per_peer"] = c.peer
		_, err := f.load()
		if err == nil || !strings.Contains(err.Error(), "max_connections_per_peer") {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
