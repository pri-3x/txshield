package evm

import (
	"context"
	"sync"
	"time"

	"github.com/pri-3x/txshield/pkg/models"
	"github.com/pri-3x/txshield/pkg/txerrors"
)

// latestCache remembers the newest block header for a moment. Every analysis
// starts by asking for it, so under load one request serves them all, and
// the simulation that follows finds its header here too.
type latestCache struct {
	ttl time.Duration

	mu    sync.Mutex
	info  models.BlockInfo
	at    time.Time
	fetch *latestFetch // in flight
}

type latestFetch struct {
	done chan struct{}
	info models.BlockInfo
	err  error
}

// byNumber returns the cached header if it is block n.
func (l *latestCache) byNumber(n uint64) (models.BlockInfo, bool) {
	if l.ttl <= 0 {
		return models.BlockInfo{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// The caller got n from this cache a moment ago; allow for that.
	if l.info.Number != n || l.at.IsZero() || time.Since(l.at) > l.ttl+2*time.Second {
		return models.BlockInfo{}, false
	}
	return l.info, true
}

// get returns the newest header, at most ttl old. Concurrent callers share
// one request, which continues when the caller that started it gives up.
func (l *latestCache) get(ctx context.Context, load func(context.Context) (models.BlockInfo, error)) (models.BlockInfo, error) {
	l.mu.Lock()
	if !l.at.IsZero() && time.Since(l.at) < l.ttl {
		defer l.mu.Unlock()
		return l.info, nil
	}
	f := l.fetch
	if f == nil {
		f = &latestFetch{done: make(chan struct{})}
		l.fetch = f
		go func() {
			lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			started := time.Now()
			f.info, f.err = load(lctx)
			l.mu.Lock()
			if f.err == nil {
				l.info, l.at = f.info, started
			}
			l.fetch = nil
			l.mu.Unlock()
			close(f.done)
		}()
	}
	l.mu.Unlock()
	select {
	case <-f.done:
		return f.info, f.err
	case <-ctx.Done():
		return models.BlockInfo{}, txerrors.Wrap(ctx.Err(), txerrors.KindTimeout, "rpc_timeout", "RPC request timed out")
	}
}
