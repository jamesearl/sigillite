package gateway

import (
	"sync"
	"time"

	"github.com/jamesearl/sigillite/logline"
)

const logWindow = time.Second

// logLimits caps each listener's log lines from clients without a key at LogBurst a second. the rest are counted by
// reason and written as one log_suppressed line when the second ends
type logLimits struct {
	log       *logline.Logger
	burst     int
	mu        sync.Mutex
	listeners map[string]*logLimit
}

// logLimit is one listener's current second
type logLimit struct {
	start      time.Time
	written    int
	suppressed map[string]int
	timer      *time.Timer
}

func newLogLimits(log *logline.Logger, burst int) *logLimits {
	return &logLimits{log: log, burst: burst, listeners: map[string]*logLimit{}}
}

// write writes r, or counts it under reason once upstream's listener hits burst this second
func (l *logLimits) write(upstream, reason string, r *logline.Record) {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := l.listeners[upstream]
	if k == nil {
		k = &logLimit{suppressed: map[string]int{}}
		l.listeners[upstream] = k
	}
	now := time.Now()
	if now.Sub(k.start) >= logWindow {
		l.flushLocked(upstream, k)
		k.start, k.written = now, 0
	}
	if k.written < l.burst {
		k.written++
		l.log.Write(r)
		return
	}
	k.suppressed[reason]++
	if k.timer == nil {
		start := k.start
		k.timer = time.AfterFunc(start.Add(logWindow).Sub(now), func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			// a line in the next second may have written this count already
			if k.start.Equal(start) {
				l.flushLocked(upstream, k)
			}
		})
	}
}

// flush writes every count still open.
func (l *logLimits) flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for upstream, k := range l.listeners {
		l.flushLocked(upstream, k)
	}
}

func (l *logLimits) flushLocked(upstream string, k *logLimit) {
	if k.timer != nil {
		k.timer.Stop()
		k.timer = nil
	}
	if len(k.suppressed) == 0 {
		return
	}
	total := 0
	for _, n := range k.suppressed {
		total += n
	}
	l.log.Write(logline.New().Str("ts", logline.Timestamp()).Str("event", "log_suppressed").Str("upstream", upstream).
		Int("suppressed", total).Counts("reasons", k.suppressed))
	k.suppressed = map[string]int{}
}
