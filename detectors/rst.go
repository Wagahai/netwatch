package detectors

import (
	"fmt"
	"log"
	"log/syslog"
	"net"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"netwatch/alerting"
	"netwatch/config"
)

// rstCounter tracks timestamped events for a single IP within a sliding window.
type rstCounter struct {
	times    []time.Time
	lastSeen time.Time
}

// count returns the number of events within the given window ending at now.
func (c *rstCounter) count(window time.Duration, now time.Time) int {
	cutoff := now.Add(-window)
	n := 0
	for _, t := range c.times {
		if t.After(cutoff) {
			n++
		}
	}
	return n
}

// prune removes events outside the window.
func (c *rstCounter) prune(window time.Duration, now time.Time) {
	cutoff := now.Add(-window)
	kept := c.times[:0]
	for _, t := range c.times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	c.times = kept
}

// maxRSTsPerIP caps how many timestamps we track per IP to bound memory.
// At 24 bytes per time.Time this is ~240 KB per IP at the cap.
const maxRSTsPerIP = 10000

// ipKey is a 16-byte array usable as a map key for an IP address.
type ipKey [16]byte

func toIPKey(ip []byte) ipKey {
	var k ipKey
	copy(k[:], net.IP(ip).To16())
	return k
}

// ipKeyFromNetIP converts a net.IP to an ipKey using the same normalisation as toIPKey.
func ipKeyFromNetIP(ip net.IP) ipKey {
	var k ipKey
	copy(k[:], ip.To16())
	return k
}

// reactiveRSTCooldownMult is the multiplier applied to the configured cooldown for
// reactive-RST alerts. These are expected behaviour so we suppress them more aggressively.
const reactiveRSTCooldownMult = 5

// RSTFloodDetector counts TCP RST packets per source and destination IP, alerting on
// floods. It is direction-aware: outbound RSTs from a local interface IP that correlate
// with inbound SYNs from the same remote IP are classified as "reactive RST" (the kernel
// responding to connection attempts on closed ports) and reported at LOG_INFO with a
// longer cooldown. Floods that do not correlate — and all inbound RST floods — retain
// LOG_WARNING / LOG_ERR severity.
type RSTFloodDetector struct {
	iface    string
	cfg      config.RSTFloodConfig
	mgr      *alerting.Manager
	localIPs map[ipKey]bool // IPs assigned to the monitored interface at startup

	mu          sync.Mutex
	bySrc       map[ipKey]*rstCounter // RSTs originating from this IP
	byDst       map[ipKey]*rstCounter // RSTs destined to this IP
	inboundSYNs map[ipKey]*rstCounter // inbound SYN senders (remote IPs that sent SYNs to a local IP)
}

// NewRSTFloodDetector creates a RSTFloodDetector for iface.
// It resolves the interface's current IP addresses to enable reactive-RST classification.
func NewRSTFloodDetector(iface string, cfg config.RSTFloodConfig, mgr *alerting.Manager) *RSTFloodDetector {
	return &RSTFloodDetector{
		iface:       iface,
		cfg:         cfg,
		mgr:         mgr,
		localIPs:    resolveLocalIPs(iface),
		bySrc:       make(map[ipKey]*rstCounter),
		byDst:       make(map[ipKey]*rstCounter),
		inboundSYNs: make(map[ipKey]*rstCounter),
	}
}

// resolveLocalIPs looks up the IP addresses currently assigned to ifaceName.
// Returns an empty map on error (disabling directional classification gracefully).
func resolveLocalIPs(ifaceName string) map[ipKey]bool {
	m := make(map[ipKey]bool)
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		log.Printf("[%s] rst: unable to resolve local IPs (directional classification disabled): %v", ifaceName, err)
		return m
	}
	addrs, err := iface.Addrs()
	if err != nil {
		log.Printf("[%s] rst: unable to list interface addresses: %v", ifaceName, err)
		return m
	}
	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil {
			m[ipKeyFromNetIP(ip)] = true
		}
	}
	return m
}

// Name returns "rst_flood".
func (d *RSTFloodDetector) Name() string { return "rst_flood" }

// HandlePacket processes a packet, updating RST and inbound-SYN counters.
func (d *RSTFloodDetector) HandlePacket(pkt gopacket.Packet) {
	netLayer := pkt.NetworkLayer()
	tcpLayer := pkt.Layer(layers.LayerTypeTCP)
	if netLayer == nil || tcpLayer == nil {
		return
	}

	tcp, _ := tcpLayer.(*layers.TCP)

	ts := pkt.Metadata().Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}

	srcRaw := netLayer.NetworkFlow().Src().Raw()
	dstRaw := netLayer.NetworkFlow().Dst().Raw()

	// Track inbound SYNs to local IPs so we can later correlate outbound RSTs.
	// A bare SYN (not SYN-ACK, not SYN-RST) destined for a local IP is recorded
	// under the sender's IP key.
	if tcp.SYN && !tcp.ACK && !tcp.RST && len(d.localIPs) > 0 {
		dstKey := toIPKey(dstRaw)
		if d.localIPs[dstKey] {
			srcKey := toIPKey(srcRaw)
			d.mu.Lock()
			d.recordEvent(d.inboundSYNs, srcKey, ts)
			d.mu.Unlock()
		}
	}

	if !tcp.RST {
		return
	}

	srcKey := toIPKey(srcRaw)
	dstKey := toIPKey(dstRaw)
	srcIP := net.IP(srcRaw).To16()
	dstIP := net.IP(dstRaw).To16()

	d.mu.Lock()
	defer d.mu.Unlock()

	d.recordEvent(d.bySrc, srcKey, ts)
	d.recordEvent(d.byDst, dstKey, ts)

	srcCnt := d.bySrc[srcKey].count(d.cfg.Window.Duration, ts)
	dstCnt := d.byDst[dstKey].count(d.cfg.Window.Duration, ts)
	threshold := d.cfg.RSTThreshold

	if srcCnt >= threshold {
		d.alertOnSrcBurst(srcKey, dstKey, srcIP, dstIP, srcCnt, threshold, ts)
	}

	// Only alert on the destination counter when the destination is a known local IP
	// (i.e. an inbound RST flood directed at our host). When the destination is a
	// remote IP, the source-side alert already covers the same packet stream — firing
	// both would double-alert on every outbound RST burst including reactive ones.
	// When localIPs is empty (monitor-mode interface) we have no basis for the
	// distinction and fall back to alerting on both directions as before.
	if dstCnt >= threshold && (len(d.localIPs) == 0 || d.localIPs[dstKey]) {
		d.alertOnDstBurst(dstKey, dstIP, dstCnt, threshold, ts)
	}
}

// recordEvent appends ts to the counter for key (creating it if needed), pruning first.
// Must be called with d.mu held.
func (d *RSTFloodDetector) recordEvent(m map[ipKey]*rstCounter, key ipKey, ts time.Time) {
	if _, ok := m[key]; !ok {
		m[key] = &rstCounter{}
	}
	c := m[key]
	c.prune(d.cfg.Window.Duration, ts)
	if len(c.times) < maxRSTsPerIP {
		c.times = append(c.times, ts)
	}
	c.lastSeen = ts
}

// alertOnSrcBurst fires an alert for a burst of RSTs originating from srcIP.
// If srcIP is a local interface IP and there is correlated inbound SYN activity
// from dstIP (the remote end), the alert is classified as a reactive RST at
// LOG_INFO with a longer cooldown. Otherwise LOG_WARNING / LOG_ERR is used.
// Must be called with d.mu held.
func (d *RSTFloodDetector) alertOnSrcBurst(srcKey, dstKey ipKey, srcIP, dstIP net.IP, count, threshold int, ts time.Time) {
	// Reactive-RST classification: only applies when the source is a local IP and
	// the destination has recently sent SYNs to us within the same window.
	if len(d.localIPs) > 0 && d.localIPs[srcKey] {
		synCount := 0
		if c, ok := d.inboundSYNs[dstKey]; ok {
			synCount = c.count(d.cfg.Window.Duration, ts)
		}
		if synCount > 0 {
			// The remote IP was probing us; this RST burst is the kernel's normal
			// closed-port response. Downgrade to INFO and apply a longer cooldown
			// so we don't drown out the half_open / tcp_handshake detectors that
			// are already covering the root cause.
			cooldown := d.cfg.Cooldown.Duration * reactiveRSTCooldownMult
			a := alerting.Alert{
				Timestamp: ts,
				Interface: d.iface,
				Detector:  d.Name(),
				Severity:  alerting.SeverityInfo,
				SyslogPri: syslog.LOG_INFO,
				Message: fmt.Sprintf(
					"Reactive RST: %s → %s: %d RSTs in %s correlating with %d inbound SYNs from %s (closed-port response; see half_open/tcp_handshake detectors)",
					srcIP, dstIP, count, d.cfg.Window.Duration, synCount, dstIP),
				Flow: &alerting.Flow{
					SrcIP: srcIP, DstIP: dstIP, Proto: "tcp",
				},
				MeasuredValue: float64(count),
				Threshold:     float64(threshold),
				Unit:          "RSTs",
			}
			d.mgr.Submit(a, cooldown)
			return
		}
	}

	// No correlation with inbound SYNs (or localIPs is unknown): treat as unusual.
	sev := alerting.SeverityWarning
	pri := syslog.Priority(syslog.LOG_WARNING)
	if count >= threshold*5 {
		sev = alerting.SeverityError
		pri = syslog.LOG_ERR
	}
	a := alerting.Alert{
		Timestamp: ts,
		Interface: d.iface,
		Detector:  d.Name(),
		Severity:  sev,
		SyslogPri: pri,
		Message: fmt.Sprintf("RST flood from %s: %d RSTs in %s (threshold: %d)",
			srcIP, count, d.cfg.Window.Duration, threshold),
		Flow:          &alerting.Flow{SrcIP: srcIP, Proto: "tcp"},
		MeasuredValue: float64(count),
		Threshold:     float64(threshold),
		Unit:          "RSTs",
	}
	d.mgr.Submit(a, d.cfg.Cooldown.Duration)
}

// alertOnDstBurst fires an alert for a burst of RSTs arriving at dstIP.
// Inbound RST floods are always LOG_WARNING / LOG_ERR — they indicate the remote
// end is resetting connections we established, which is unusual regardless of
// local SYN activity.
// Must be called with d.mu held.
func (d *RSTFloodDetector) alertOnDstBurst(dstKey ipKey, dstIP net.IP, count, threshold int, ts time.Time) {
	sev := alerting.SeverityWarning
	pri := syslog.Priority(syslog.LOG_WARNING)
	if count >= threshold*5 {
		sev = alerting.SeverityError
		pri = syslog.LOG_ERR
	}
	a := alerting.Alert{
		Timestamp: ts,
		Interface: d.iface,
		Detector:  d.Name(),
		Severity:  sev,
		SyslogPri: pri,
		Message: fmt.Sprintf("RST flood to %s: %d RSTs in %s (threshold: %d)",
			dstIP, count, d.cfg.Window.Duration, threshold),
		Flow:          &alerting.Flow{DstIP: dstIP, Proto: "tcp"},
		MeasuredValue: float64(count),
		Threshold:     float64(threshold),
		Unit:          "RSTs",
	}
	d.mgr.Submit(a, d.cfg.Cooldown.Duration)
}

// EvictStaleEntries removes IP counters not seen within maxAge.
func (d *RSTFloodDetector) EvictStaleEntries(maxAge time.Duration) {
	cutoff := time.Now().Add(-maxAge)
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, c := range d.bySrc {
		if c.lastSeen.Before(cutoff) {
			delete(d.bySrc, k)
		}
	}
	for k, c := range d.byDst {
		if c.lastSeen.Before(cutoff) {
			delete(d.byDst, k)
		}
	}
	for k, c := range d.inboundSYNs {
		if c.lastSeen.Before(cutoff) {
			delete(d.inboundSYNs, k)
		}
	}
}
