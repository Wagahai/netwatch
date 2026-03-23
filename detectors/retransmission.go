package detectors

import (
	"fmt"
	"log/syslog"
	"net"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"netwatch/alerting"
	"netwatch/config"
)

// seqRecord holds a seen sequence number and when it was seen.
type seqRecord struct {
	seq  uint32
	seen time.Time
}

// retransFlow tracks retransmissions for a single flow.
type retransFlow struct {
	seqs        []seqRecord // ring buffer of recent seq numbers
	retransCnt  int         // retransmissions in current window
	windowStart time.Time
	lastSeen    time.Time
}

// maxRetransFlows caps the per-interface flow table to prevent memory exhaustion.
const maxRetransFlows = 100000

// RetransmissionDetector detects excessive TCP retransmissions per-flow and in aggregate.
type RetransmissionDetector struct {
	iface string
	cfg   config.TCPRetransmissionConfig
	mgr   *alerting.Manager

	mu           sync.Mutex
	flows        map[FlowKey]*retransFlow
	totalPkts    uint64
	totalRetrans uint64
	windowStart  time.Time // when current aggregate window began
}

// NewRetransmissionDetector creates a RetransmissionDetector for iface.
func NewRetransmissionDetector(iface string, cfg config.TCPRetransmissionConfig, mgr *alerting.Manager) *RetransmissionDetector {
	return &RetransmissionDetector{
		iface:       iface,
		cfg:         cfg,
		mgr:         mgr,
		flows:       make(map[FlowKey]*retransFlow),
		windowStart: time.Now(),
	}
}

// Name returns "tcp_retransmission".
func (d *RetransmissionDetector) Name() string { return "tcp_retransmission" }

// HandlePacket processes a packet, detecting retransmitted TCP segments.
func (d *RetransmissionDetector) HandlePacket(pkt gopacket.Packet) {
	netLayer := pkt.NetworkLayer()
	tcpLayer := pkt.Layer(layers.LayerTypeTCP)
	if netLayer == nil || tcpLayer == nil {
		return
	}

	tcp, _ := tcpLayer.(*layers.TCP)

	// Skip keep-alives: zero-length non-SYN non-FIN packets are keep-alives
	dataLen := len(tcp.Payload)
	isSYNorFIN := tcp.SYN || tcp.FIN
	if dataLen == 0 && !isSYNorFIN {
		return
	}

	ts := pkt.Metadata().Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}

	srcIP := netLayer.NetworkFlow().Src().Raw()
	dstIP := netLayer.NetworkFlow().Dst().Raw()
	key := MakeFlowKey(6, srcIP, uint16(tcp.SrcPort), dstIP, uint16(tcp.DstPort))

	d.mu.Lock()
	defer d.mu.Unlock()

	// Reset aggregate counters each window to prevent uint64 overflow over very long uptimes.
	if ts.Sub(d.windowStart) > d.cfg.Window.Duration {
		d.totalPkts = 0
		d.totalRetrans = 0
		d.windowStart = ts
	}
	d.totalPkts++

	flow, ok := d.flows[key]
	if !ok {
		// Enforce flow table cap to prevent memory exhaustion from attacker-controlled flows.
		if len(d.flows) >= maxRetransFlows {
			return // defer will unlock
		}
		flow = &retransFlow{windowStart: ts}
		d.flows[key] = flow
	}
	flow.lastSeen = ts

	// Check if this sequence number was recently seen (retransmission)
	isRetrans := false
	seq := tcp.Seq
	cutoff := ts.Add(-d.cfg.Window.Duration)

	// Prune old entries and check for duplicate seq
	newSeqs := flow.seqs[:0]
	for _, r := range flow.seqs {
		if r.seen.Before(cutoff) {
			continue
		}
		if r.seq == seq {
			isRetrans = true
		}
		newSeqs = append(newSeqs, r)
	}
	// Replace with pruned slice (keep cap)
	if len(newSeqs) == 0 {
		flow.seqs = flow.seqs[:0]
	} else {
		flow.seqs = newSeqs
	}
	flow.seqs = append(flow.seqs, seqRecord{seq: seq, seen: ts})

	// Reset window if needed
	if ts.Sub(flow.windowStart) > d.cfg.Window.Duration {
		flow.retransCnt = 0
		flow.windowStart = ts
	}

	if isRetrans {
		flow.retransCnt++
		d.totalRetrans++

		if flow.retransCnt >= d.cfg.PerFlowThreshold {
			srcIPNet := net.IP(srcIP).To16()
			dstIPNet := net.IP(dstIP).To16()
			a := alerting.Alert{
				Timestamp: ts,
				Interface: d.iface,
				Detector:  d.Name(),
				Severity:  alerting.SeverityWarning,
				SyslogPri: syslog.LOG_WARNING,
				Message: fmt.Sprintf("TCP retransmissions: %s:%d → %s:%d has %d retransmissions in %s (threshold: %d)",
					srcIPNet, tcp.SrcPort, dstIPNet, tcp.DstPort,
					flow.retransCnt, d.cfg.Window.Duration, d.cfg.PerFlowThreshold),
				Flow: &alerting.Flow{
					SrcIP: srcIPNet, SrcPort: uint16(tcp.SrcPort),
					DstIP: dstIPNet, DstPort: uint16(tcp.DstPort),
					Proto: "tcp",
				},
				MeasuredValue: float64(flow.retransCnt),
				Threshold:     float64(d.cfg.PerFlowThreshold),
				Unit:          "retransmissions",
			}
			d.mgr.Submit(a, d.cfg.Cooldown.Duration)
		}
	}

	// Check aggregate retransmission rate
	if d.totalPkts > 0 {
		pct := float64(d.totalRetrans) / float64(d.totalPkts) * 100.0
		if pct >= d.cfg.AggregatePctThreshold {
			a := alerting.Alert{
				Timestamp: ts,
				Interface: d.iface,
				Detector:  d.Name(),
				Severity:  alerting.SeverityWarning,
				SyslogPri: syslog.LOG_WARNING,
				Message: fmt.Sprintf("High aggregate retransmission rate on %s: %.1f%% (threshold: %.1f%%)",
					d.iface, pct, d.cfg.AggregatePctThreshold),
				MeasuredValue: pct,
				Threshold:     d.cfg.AggregatePctThreshold,
				Unit:          "%",
			}
			d.mgr.Submit(a, d.cfg.Cooldown.Duration)
		}
	}
}

// EvictStaleFlows removes flows not seen within the configured max age.
func (d *RetransmissionDetector) EvictStaleFlows(maxAge time.Duration) {
	cutoff := time.Now().Add(-maxAge)
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, f := range d.flows {
		if f.lastSeen.Before(cutoff) {
			delete(d.flows, k)
		}
	}
}
