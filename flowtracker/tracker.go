// Package flowtracker provides shared flow table management with eviction and cleanup.
package flowtracker

import (
	"log"
	"sync"
	"time"

	"netwatch/detectors"
)

// Evictable is implemented by detectors that hold per-flow state and support eviction.
type Evictable interface {
	EvictStaleFlows(maxAge time.Duration)
}

// Expirable is implemented by detectors that need periodic expiry checks (e.g. unanswered SYNs).
type Expirable interface {
	ExpireStale(now time.Time)
}

// RSTEvictable is for the RST flood detector which tracks per-IP state.
type RSTEvictable interface {
	EvictStaleEntries(maxAge time.Duration)
}

// Tracker manages periodic cleanup across all detectors for a single interface.
type Tracker struct {
	iface           string
	maxFlows        int
	flowMaxAge      time.Duration
	cleanupInterval time.Duration

	mu         sync.Mutex
	flowCount  int

	evictable  []Evictable
	expirable  []Expirable
	rstEvict   []RSTEvictable

	done chan struct{}
}

// New creates a Tracker for the given interface with the provided limits.
func New(iface string, maxFlows int, flowMaxAge, cleanupInterval time.Duration) *Tracker {
	return &Tracker{
		iface:           iface,
		maxFlows:        maxFlows,
		flowMaxAge:      flowMaxAge,
		cleanupInterval: cleanupInterval,
		done:            make(chan struct{}),
	}
}

// RegisterEvictable adds a detector that supports flow eviction.
func (t *Tracker) RegisterEvictable(d Evictable) {
	t.evictable = append(t.evictable, d)
}

// RegisterExpirable adds a detector that needs periodic state expiry.
func (t *Tracker) RegisterExpirable(d Expirable) {
	t.expirable = append(t.expirable, d)
}

// RegisterRSTEvictable adds the RST flood detector for per-IP cleanup.
func (t *Tracker) RegisterRSTEvictable(d RSTEvictable) {
	t.rstEvict = append(t.rstEvict, d)
}

// Start launches the periodic cleanup goroutine.
func (t *Tracker) Start() {
	go t.run()
}

// Stop halts the cleanup goroutine.
func (t *Tracker) Stop() {
	close(t.done)
}

func (t *Tracker) run() {
	ticker := time.NewTicker(t.cleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-t.done:
			return
		case now := <-ticker.C:
			t.cleanup(now)
		}
	}
}

func (t *Tracker) cleanup(now time.Time) {
	for _, d := range t.evictable {
		d.EvictStaleFlows(t.flowMaxAge)
	}
	for _, d := range t.expirable {
		d.ExpireStale(now)
	}
	for _, d := range t.rstEvict {
		d.EvictStaleEntries(t.flowMaxAge)
	}
}

// TrackFlowKey records a flow key and enforces the max flow cap.
// Returns false and logs a warning if the cap is exceeded (eviction should be triggered).
func (t *Tracker) TrackFlowKey(_ detectors.FlowKey) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.flowCount >= t.maxFlows {
		log.Printf("[%s] flow table cap reached (%d flows); evicting stale entries", t.iface, t.maxFlows)
		return false
	}
	t.flowCount++
	return true
}

// ReleaseFlow decrements the tracked flow count.
func (t *Tracker) ReleaseFlow() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.flowCount > 0 {
		t.flowCount--
	}
}
