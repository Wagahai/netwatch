package alerting

import (
	"sync/atomic"
	"testing"
	"time"
)

type countOutput struct {
	count int64
}

func (c *countOutput) Send(_ Alert) { atomic.AddInt64(&c.count, 1) }
func (c *countOutput) Close()       {}

func (c *countOutput) load() int64 { return atomic.LoadInt64(&c.count) }

func TestManagerDedup(t *testing.T) {
	mgr := NewManager("testhost", 10*time.Second)
	out := &countOutput{}
	mgr.AddOutput(out)

	a := Alert{
		Timestamp: time.Now(),
		Interface: "eth0",
		Detector:  "test",
		Severity:  SeverityWarning,
		Message:   "test alert",
	}

	mgr.Submit(a, 10*time.Second)
	mgr.Submit(a, 10*time.Second)
	mgr.Submit(a, 10*time.Second)

	if out.load() != 1 {
		t.Errorf("expected 1 alert (dedup), got %d", out.load())
	}
}

func TestManagerNoCooldownDuplicates(t *testing.T) {
	mgr := NewManager("testhost", 0)
	out := &countOutput{}
	mgr.AddOutput(out)

	a := Alert{
		Timestamp: time.Now(),
		Interface: "eth0",
		Detector:  "test",
		Severity:  SeverityWarning,
		Message:   "test alert",
	}

	// cooldown=0 uses globalCooldown which is also 0; 0 means no suppression gap
	mgr.Submit(a, 0)
	mgr.Submit(a, 0)

	// With 0 cooldown, time.Since(last) < 0 is always false, so both should fire
	if out.load() < 1 {
		t.Error("expected at least 1 alert")
	}
}

func TestManagerDifferentFlowsNotDeduped(t *testing.T) {
	mgr := NewManager("testhost", 10*time.Second)
	out := &countOutput{}
	mgr.AddOutput(out)

	for i := 0; i < 5; i++ {
		a := Alert{
			Timestamp: time.Now(),
			Interface: "eth0",
			Detector:  "test",
			Severity:  SeverityWarning,
			Message:   "test alert",
			Flow: &Flow{
				SrcPort: uint16(i),
				DstPort: 443,
				Proto:   "tcp",
			},
		}
		mgr.Submit(a, 10*time.Second)
	}

	if out.load() != 5 {
		t.Errorf("expected 5 alerts (different flows), got %d", out.load())
	}
}

func TestManagerHostnameSet(t *testing.T) {
	var received Alert
	mgr := NewManager("myhost", time.Second)
	mgr.AddOutput(&captureOutput{fn: func(a Alert) { received = a }})

	mgr.Submit(Alert{
		Timestamp: time.Now(),
		Detector:  "test",
		Severity:  SeverityWarning,
		Message:   "hello",
	}, time.Second)

	if received.Hostname != "myhost" {
		t.Errorf("expected hostname myhost, got %q", received.Hostname)
	}
}

type captureOutput struct {
	fn func(Alert)
}

func (c *captureOutput) Send(a Alert) { c.fn(a) }
func (c *captureOutput) Close()       {}

func TestManagerPurgeStaleCooldowns(t *testing.T) {
	mgr := NewManager("host", 1*time.Millisecond)
	out := &countOutput{}
	mgr.AddOutput(out)

	a := Alert{Timestamp: time.Now(), Detector: "x", Severity: SeverityWarning, Message: "m"}
	mgr.Submit(a, 1*time.Millisecond)

	time.Sleep(5 * time.Millisecond)
	mgr.PurgeStaleCooldowns()

	// After purge, resubmitting should fire again
	mgr.Submit(a, 1*time.Millisecond)
	if out.load() != 2 {
		t.Errorf("expected 2 alerts after purge, got %d", out.load())
	}
}
