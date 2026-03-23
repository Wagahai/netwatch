// Package alerting routes, deduplicates, and dispatches netwatch alerts.
package alerting

import (
	"fmt"
	"log/syslog"
	"net"
	"sync"
	"time"
)

// Severity maps to syslog severity levels.
type Severity string

const (
	SeverityInfo    Severity = "info"
	SeverityWarning Severity = "warning"
	SeverityError   Severity = "error"
)

// Flow describes the network flow associated with an alert.
type Flow struct {
	SrcIP   net.IP `json:"src_ip"`
	SrcPort uint16 `json:"src_port"`
	DstIP   net.IP `json:"dst_ip"`
	DstPort uint16 `json:"dst_port"`
	Proto   string `json:"protocol"`
}

// Alert represents a single alert produced by a detector.
type Alert struct {
	Timestamp     time.Time `json:"timestamp"`
	Hostname      string    `json:"hostname"`
	Interface     string    `json:"interface"`
	Detector      string    `json:"detector"`
	Severity      Severity  `json:"severity"`
	Message       string    `json:"message"`
	Flow          *Flow     `json:"flow,omitempty"`
	MeasuredValue float64   `json:"measured_value,omitempty"`
	Threshold     float64   `json:"threshold,omitempty"`
	Unit          string    `json:"unit,omitempty"`
	SyslogPri     syslog.Priority `json:"-"`
}

// dedupKey identifies a unique alert for deduplication purposes.
type dedupKey struct {
	detector  string
	flowKey   string
	severity  Severity
	message   string
}

func alertDedupKey(a Alert) dedupKey {
	fk := ""
	if a.Flow != nil {
		fk = fmt.Sprintf("%s:%d->%s:%d/%s",
			a.Flow.SrcIP, a.Flow.SrcPort,
			a.Flow.DstIP, a.Flow.DstPort,
			a.Flow.Proto)
	}
	return dedupKey{
		detector: a.Detector,
		flowKey:  fk,
		severity: a.Severity,
		message:  a.Message,
	}
}

// Output is implemented by each alert sink (syslog, console, webhook).
type Output interface {
	// Send dispatches an alert. Implementations must be non-blocking or run async.
	Send(a Alert)
	// Close releases any resources held by the output.
	Close()
}

// Manager deduplicates alerts and fans them out to registered outputs.
type Manager struct {
	hostname       string
	globalCooldown time.Duration

	mu             sync.Mutex
	lastSeen       map[dedupKey]time.Time

	outputs []Output
}

// NewManager creates a Manager with the given hostname and global dedup cooldown.
func NewManager(hostname string, globalCooldown time.Duration) *Manager {
	return &Manager{
		hostname:       hostname,
		globalCooldown: globalCooldown,
		lastSeen:       make(map[dedupKey]time.Time),
	}
}

// AddOutput registers an output sink.
func (m *Manager) AddOutput(o Output) {
	m.outputs = append(m.outputs, o)
}

// Submit accepts an alert, applies deduplication, and dispatches to all outputs.
// The cooldown parameter is the per-detector cooldown; if zero, the global cooldown applies.
func (m *Manager) Submit(a Alert, cooldown time.Duration) {
	if cooldown == 0 {
		cooldown = m.globalCooldown
	}

	a.Hostname = m.hostname

	key := alertDedupKey(a)

	m.mu.Lock()
	last, seen := m.lastSeen[key]
	if seen && time.Since(last) < cooldown {
		m.mu.Unlock()
		return
	}
	m.lastSeen[key] = time.Now()
	m.mu.Unlock()

	for _, o := range m.outputs {
		o.Send(a)
	}
}

// Close shuts down all registered outputs.
func (m *Manager) Close() {
	for _, o := range m.outputs {
		o.Close()
	}
}

// PurgeStaleCooldowns removes dedup entries older than 2× the global cooldown to
// prevent unbounded memory growth during long-running operation.
func (m *Manager) PurgeStaleCooldowns() {
	cutoff := time.Now().Add(-2 * m.globalCooldown)
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, t := range m.lastSeen {
		if t.Before(cutoff) {
			delete(m.lastSeen, k)
		}
	}
}
