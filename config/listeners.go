package config

import (
	"fmt"
	"sort"
)

// Listeners are what a process binds at start: the listen host and each upstream id's port.
type Listeners struct {
	Host  string
	Ports map[string]int
}

// Listeners returns the instance's listen host and each upstream's port, by upstream id.
func (i *Instance) Listeners() Listeners {
	l := Listeners{Host: i.ListenHost, Ports: map[string]int{}}
	for _, u := range i.Upstreams {
		l.Ports[u.ID] = u.ListenPort
	}
	return l
}

// LoadListeners reads only listen_host and each upstream's id and listen_port from the config at path, on the
// same grammar as Load, so a config whose profiles or secret files have changed since it was loaded still names
// its listeners.
func LoadListeners(path string, read Reader) (Listeners, error) {
	data, err := read(path)
	if err != nil {
		return Listeners{}, fail("config file unreadable")
	}
	v, err := decodeStrict(data)
	if err != nil {
		return Listeners{}, fail("config: %v", err)
	}
	top, ok := v.(map[string]any)
	if !ok {
		return Listeners{}, fail("config: want an object")
	}
	l := Listeners{Ports: map[string]int{}}
	if l.Host, err = matching(top["listen_host"], ipv4RE, "listen_host"); err != nil {
		return Listeners{}, err
	}
	ups, err := list(top["upstreams"], "upstreams")
	if err != nil {
		return Listeners{}, err
	}
	used := map[int]bool{}
	for i, raw := range ups {
		where := fmt.Sprintf("upstreams[%d]", i)
		m, ok := raw.(map[string]any)
		if !ok {
			return Listeners{}, fail("%s: want an object", where)
		}
		id, err := matching(m["id"], shortIDRE, where+".id")
		if err != nil {
			return Listeners{}, err
		}
		port, err := integer(m["listen_port"], where+".listen_port", 1, 65535)
		if err != nil {
			return Listeners{}, err
		}
		if _, dup := l.Ports[id]; dup {
			return Listeners{}, fail("upstream %s: duplicate id", id)
		}
		if used[port] {
			return Listeners{}, fail("upstream %s: listen_port %d used twice", id, port)
		}
		l.Ports[id], used[port] = port, true
	}
	return l, nil
}

// Restart lists, sorted, what a process bound to l needs a restart for to serve next as written: "added:<id>"
// for an upstream with no listener, "moved:<id>" for one whose port changed, "removed:<id>" for a listener next
// has no upstream for, and "listen_host" when the host changed. Empty when a reload applies next whole.
func (l Listeners) Restart(next Listeners) []string {
	out := []string{}
	for id, p := range next.Ports {
		switch q, ok := l.Ports[id]; {
		case !ok:
			out = append(out, "added:"+id)
		case q != p:
			out = append(out, "moved:"+id)
		}
	}
	for id := range l.Ports {
		if _, ok := next.Ports[id]; !ok {
			out = append(out, "removed:"+id)
		}
	}
	if l.Host != next.Host {
		out = append(out, "listen_host")
	}
	sort.Strings(out)
	return out
}
