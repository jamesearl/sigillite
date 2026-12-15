// Package reload watches an instance config, its profiles and every key and digest file it names, and applies a
// changed config once two polls in a row read the same files and they validate. An invalid change is logged once
// and the last good config keeps serving. A reload_error names the fault and quotes no secret file.
//
// Files are compared by content and modification times are ignored, so a change counts however it was made: edited in
// place, replaced, or a Kubernetes update of a mounted Secret or ConfigMap, which writes the files into a new directory
// and switches a `..data` symlink to it.
//
// How a reload works and what needs a restart is on the Operations page at https://jamesearl.github.io/sigillite/.
package reload

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"time"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/logline"
)

// Interval is how often serve polls.
const Interval = 2 * time.Second

// Snapshot fingerprints the files one load read, in the order it read them.
type Snapshot struct {
	sum   [sha256.Size]byte
	paths []string
}

type recorder struct {
	read  config.Reader
	h     hash.Hash
	paths []string
}

func newRecorder(read config.Reader) *recorder {
	return &recorder{read: read, h: sha256.New()}
}

// readFile calls read and hashes the path, whether the read failed, and the bytes
func (r *recorder) readFile(path string) ([]byte, error) {
	data, err := r.read(path)
	r.paths = append(r.paths, path)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(path)))
	r.h.Write(n[:])
	r.h.Write([]byte(path))
	if err != nil {
		r.h.Write([]byte{0})
		return nil, err
	}
	binary.BigEndian.PutUint64(n[:], uint64(len(data)))
	r.h.Write([]byte{1})
	r.h.Write(n[:])
	r.h.Write(data)
	return data, err
}

func (r *recorder) snapshot() Snapshot {
	var s Snapshot
	copy(s.sum[:], r.h.Sum(nil))
	s.paths = r.paths
	return s
}

// Load is config.Load with every file it reads fingerprinted, so serve and check load exactly as a reload does.
func Load(path string, read config.Reader) (*config.Instance, Snapshot, error) {
	r := newRecorder(read)
	inst, err := config.Load(path, r.readFile)
	return inst, r.snapshot(), err
}

func reread(s Snapshot, read config.Reader) [sha256.Size]byte {
	r := newRecorder(read)
	for _, p := range s.paths {
		r.readFile(p)
	}
	return r.snapshot().sum
}

// Watcher polls one config. Use it from one goroutine.
type Watcher struct {
	path  string
	read  config.Reader
	apply func(*config.Instance) []string
	log   func(*logline.Record)
	live  Snapshot
	// candidate is the last set read that differs from the live one. attempted is the last set applied or refused,
	// so a refused set is reported once
	candidate, attempted *[sha256.Size]byte
}

// New watches the config at path. live is the Snapshot it was loaded with. apply swaps in a new instance and
// returns what still needs a restart.
func New(path string, read config.Reader, live Snapshot, apply func(*config.Instance) []string, log func(*logline.Record)) *Watcher {
	return &Watcher{path: path, read: read, apply: apply, log: log, live: live}
}

// Poll checks the files once and applies or reports a set that has settled.
func (w *Watcher) Poll() {
	if reread(w.live, w.read) == w.live.sum {
		w.candidate, w.attempted = nil, nil
		return
	}
	inst, snap, err := Load(w.path, w.read)
	if snap.sum == w.live.sum {
		return
	}
	if w.candidate == nil || *w.candidate != snap.sum {
		w.candidate = &snap.sum
		return
	}
	if w.attempted != nil && *w.attempted == snap.sum {
		return
	}
	w.attempted = &snap.sum
	if err != nil {
		w.log(logline.New().Str("ts", logline.Timestamp()).Str("event", "reload_error").Str("error", err.Error()).
			Str("kept", "last_good"))
		return
	}
	pending := w.apply(inst)
	w.live = snap
	w.log(Summary(logline.New().Str("ts", logline.Timestamp()).Str("event", "reload_ok"), inst).Strs("restart_needed", pending))
}

// Run polls every interval until ctx ends.
func (w *Watcher) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.Poll()
		}
	}
}

// Summary adds an instance's upstream ids to r, with the number of grants and keys, every key's label, the retired
// ones, and the upstreams that hold a previous upstream key. It adds no key's value.
func Summary(r *logline.Record, inst *config.Instance) *logline.Record {
	ids, labels, retired, previous := []string{}, []string{}, []string{}, []string{}
	grants := 0
	for _, u := range inst.Upstreams {
		ids = append(ids, u.ID)
		grants += len(u.Grants)
		for _, g := range u.Grants {
			for _, k := range g.Keys {
				labels = append(labels, k.Label)
				if k.Retired {
					retired = append(retired, k.Label)
				}
			}
		}
		if u.PreviousKey != "" {
			previous = append(previous, u.ID)
		}
	}
	return r.Strs("upstreams", ids).Int("grants", grants).Int("keys", len(labels)).Strs("labels", labels).
		Strs("retired", retired).Strs("previous_upstream_keys", previous)
}
