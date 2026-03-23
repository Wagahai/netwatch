package detectors

import (
	"fmt"
	"log/syslog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"netwatch/alerting"
	"netwatch/config"
)

// synEntry tracks a pending SYN waiting for its SYN-ACK.
type synEntry struct {
	sentAt   time.Time
	srcIP    net.IP
	srcPort  uint16
	dstIP    net.IP
	dstPort  uint16
}

// halfOpenEntry tracks the state of a connection attempting a full handshake.
type halfOpenEntry struct {
	synAt    time.Time
	synAckAt time.Time
	state    int // 0=SYN seen, 1=SYN-ACK seen
}

// maxFilterDests limits the filter_destinations list to prevent linear-scan CPU exhaustion.
const maxFilterDests = 256

// maxHandshakeFlows caps the pending SYN and half-open tables to prevent memory exhaustion.
const maxHandshakeFlows = 50000

// HandshakeDetector detects slow TCP handshakes, unanswered SYNs, and half-open connections.
type HandshakeDetector struct {
	iface    string
	cfg      config.TCPHandshakeConfig
	halfCfg  config.HalfOpenConfig
	mgr      *alerting.Manager

	mu          sync.Mutex
	pendingSYNs map[FlowKey]synEntry      // SYN → waiting for SYN-ACK
	halfOpen    map[FlowKey]halfOpenEntry // SYN-ACK seen, waiting for ACK

	filterNets  []filterDest
}

type filterDest struct {
	ip   net.IP
	cidr *net.IPNet
	port uint16 // 0 = any
}

// NewHandshakeDetector creates a HandshakeDetector for iface using the provided configs.
func NewHandshakeDetector(iface string, cfg config.TCPHandshakeConfig, halfCfg config.HalfOpenConfig, mgr *alerting.Manager) (*HandshakeDetector, error) {
	d := &HandshakeDetector{
		iface:       iface,
		cfg:         cfg,
		halfCfg:     halfCfg,
		mgr:         mgr,
		pendingSYNs: make(map[FlowKey]synEntry),
		halfOpen:    make(map[FlowKey]halfOpenEntry),
	}

	if len(cfg.FilterDestinations) > maxFilterDests {
		return nil, fmt.Errorf("handshake: filter_destinations exceeds maximum of %d entries", maxFilterDests)
	}
	for _, dst := range cfg.FilterDestinations {
		fd, err := parseFilterDest(dst)
		if err != nil {
			return nil, fmt.Errorf("handshake: %w", err)
		}
		d.filterNets = append(d.filterNets, fd)
	}

	return d, nil
}

// Name returns "tcp_handshake".
func (d *HandshakeDetector) Name() string { return "tcp_handshake" }

// HandlePacket processes a packet looking for TCP SYN, SYN-ACK, and ACK.
func (d *HandshakeDetector) HandlePacket(pkt gopacket.Packet) {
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

	srcIP := netLayer.NetworkFlow().Src().Raw()
	dstIP := netLayer.NetworkFlow().Dst().Raw()
	srcPort := uint16(tcp.SrcPort)
	dstPort := uint16(tcp.DstPort)

	isSYN := tcp.SYN && !tcp.ACK
	isSYNACK := tcp.SYN && tcp.ACK
	isACK := tcp.ACK && !tcp.SYN && !tcp.FIN && !tcp.RST

	switch {
	case isSYN:
		if !d.matchesFilter(dstIP, dstPort) {
			return
		}
		key := MakeFlowKey(6, srcIP, srcPort, dstIP, dstPort)
		d.mu.Lock()
		if len(d.pendingSYNs) >= maxHandshakeFlows {
			// Table full; drop rather than grow unboundedly (attacker-controllable)
			d.mu.Unlock()
			return
		}
		d.pendingSYNs[key] = synEntry{
			sentAt:  ts,
			srcIP:   net.IP(srcIP).To16(),
			srcPort: srcPort,
			dstIP:   net.IP(dstIP).To16(),
			dstPort: dstPort,
		}
		if d.halfCfg.Enabled {
			d.halfOpen[key] = halfOpenEntry{synAt: ts, state: 0}
		}
		d.mu.Unlock()

	case isSYNACK:
		// The SYN-ACK comes from dstIP:dstPort → srcIP:srcPort relative to the original SYN
		synKey := MakeFlowKey(6, dstIP, dstPort, srcIP, srcPort)
		d.mu.Lock()
		entry, ok := d.pendingSYNs[synKey]
		if ok {
			elapsed := ts.Sub(entry.sentAt)
			delete(d.pendingSYNs, synKey)
			if d.halfCfg.Enabled {
				d.halfOpen[synKey] = halfOpenEntry{synAt: entry.sentAt, synAckAt: ts, state: 1}
			}
			d.mu.Unlock()

			if elapsed > d.cfg.Threshold.Duration {
				a := alerting.Alert{
					Timestamp: ts,
					Interface: d.iface,
					Detector:  d.Name(),
					Severity:  alerting.SeverityWarning,
					SyslogPri: syslog.LOG_WARNING,
					Message: fmt.Sprintf("Slow TCP handshake: %s:%d → %s:%d took %dms (threshold: %dms)",
						entry.srcIP, entry.srcPort, entry.dstIP, entry.dstPort,
						elapsed.Milliseconds(), d.cfg.Threshold.Duration.Milliseconds()),
					Flow: &alerting.Flow{
						SrcIP: entry.srcIP, SrcPort: entry.srcPort,
						DstIP: entry.dstIP, DstPort: entry.dstPort,
						Proto: "tcp",
					},
					MeasuredValue: float64(elapsed.Milliseconds()),
					Threshold:     float64(d.cfg.Threshold.Duration.Milliseconds()),
					Unit:          "ms",
				}
				d.mgr.Submit(a, d.cfg.Cooldown.Duration)
			}
		} else {
			d.mu.Unlock()
		}

	case isACK:
		// Complete a half-open entry if it's in SYN-ACK state
		if !d.halfCfg.Enabled {
			return
		}
		synKey := MakeFlowKey(6, srcIP, srcPort, dstIP, dstPort)
		d.mu.Lock()
		_, ok := d.halfOpen[synKey]
		if ok {
			delete(d.halfOpen, synKey)
		}
		d.mu.Unlock()
	}
}

// ExpireStale removes pending SYNs and half-open entries older than the configured timeouts,
// firing alerts for unanswered SYNs and exceeded half-open thresholds.
func (d *HandshakeDetector) ExpireStale(now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()

	for key, e := range d.pendingSYNs {
		if now.Sub(e.sentAt) > d.cfg.SYNTimeout.Duration {
			delete(d.pendingSYNs, key)
			a := alerting.Alert{
				Timestamp: now,
				Interface: d.iface,
				Detector:  d.Name(),
				Severity:  alerting.SeverityError,
				SyslogPri: syslog.LOG_ERR,
				Message: fmt.Sprintf("Unanswered SYN: %s:%d → %s:%d (no SYN-ACK after %dms)",
					e.srcIP, e.srcPort, e.dstIP, e.dstPort,
					d.cfg.SYNTimeout.Duration.Milliseconds()),
				Flow: &alerting.Flow{
					SrcIP: e.srcIP, SrcPort: e.srcPort,
					DstIP: e.dstIP, DstPort: e.dstPort,
					Proto: "tcp",
				},
				MeasuredValue: float64(now.Sub(e.sentAt).Milliseconds()),
				Threshold:     float64(d.cfg.SYNTimeout.Duration.Milliseconds()),
				Unit:          "ms",
			}
			d.mgr.Submit(a, d.cfg.Cooldown.Duration)
		}
	}

	if !d.halfCfg.Enabled {
		return
	}

	// Expire half-open connections waiting for ACK
	for key, e := range d.halfOpen {
		if e.state == 1 && now.Sub(e.synAckAt) > d.halfCfg.ACKTimeout.Duration {
			delete(d.halfOpen, key)
		}
	}

	// Alert if too many half-open connections
	if len(d.halfOpen) > d.halfCfg.HalfOpenThreshold {
		a := alerting.Alert{
			Timestamp: now,
			Interface: d.iface,
			Detector:  "half_open",
			Severity:  alerting.SeverityError,
			SyslogPri: syslog.LOG_ERR,
			Message: fmt.Sprintf("Too many half-open connections: %d (threshold: %d)",
				len(d.halfOpen), d.halfCfg.HalfOpenThreshold),
			MeasuredValue: float64(len(d.halfOpen)),
			Threshold:     float64(d.halfCfg.HalfOpenThreshold),
			Unit:          "connections",
		}
		d.mgr.Submit(a, d.halfCfg.Cooldown.Duration)
	}
}

// matchesFilter returns true if there are no destination filters, or if the given
// dstIP:dstPort matches at least one filter entry.
func (d *HandshakeDetector) matchesFilter(dstIP []byte, dstPort uint16) bool {
	if len(d.filterNets) == 0 {
		return true
	}
	ip := net.IP(dstIP)
	for _, f := range d.filterNets {
		if f.cidr != nil {
			if f.cidr.Contains(ip) && (f.port == 0 || f.port == dstPort) {
				return true
			}
		} else if f.ip != nil {
			if f.ip.Equal(ip) && (f.port == 0 || f.port == dstPort) {
				return true
			}
		}
	}
	return false
}

func parseFilterDest(dst string) (filterDest, error) {
	if strings.Contains(dst, "/") {
		_, cidr, err := net.ParseCIDR(dst)
		if err != nil {
			return filterDest{}, fmt.Errorf("invalid CIDR %q: %w", dst, err)
		}
		return filterDest{cidr: cidr}, nil
	}
	host, portStr, err := net.SplitHostPort(dst)
	if err == nil {
		ip := net.ParseIP(host)
		if ip == nil {
			return filterDest{}, fmt.Errorf("invalid IP in %q", dst)
		}
		portVal, err2 := strconv.ParseUint(portStr, 10, 16)
		if err2 != nil || portVal == 0 || portVal > 65535 {
			return filterDest{}, fmt.Errorf("invalid port in %q: must be 1–65535", dst)
		}
		return filterDest{ip: ip, port: uint16(portVal)}, nil
	}
	ip := net.ParseIP(dst)
	if ip == nil {
		return filterDest{}, fmt.Errorf("invalid IP %q", dst)
	}
	return filterDest{ip: ip}, nil
}
