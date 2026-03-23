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

// maxFragsPerIP caps the fragment timestamp slice per source IP to bound memory.
const maxFragsPerIP = 10000

// fragCounter tracks IP fragment counts for a source IP within a sliding window.
type fragCounter struct {
	times    []time.Time
	lastSeen time.Time
}

func (f *fragCounter) prune(window time.Duration, now time.Time) {
	cutoff := now.Add(-window)
	pruned := f.times[:0]
	for _, t := range f.times {
		if t.After(cutoff) {
			pruned = append(pruned, t)
		}
	}
	f.times = pruned
}

// AnomalyDetector detects malformed packets: invalid TCP flags, zero-TTL, and IP fragmentation floods.
type AnomalyDetector struct {
	iface string
	cfg   config.PacketAnomalyConfig
	mgr   *alerting.Manager

	mu      sync.Mutex
	fragMap map[ipKey]*fragCounter
}

// NewAnomalyDetector creates an AnomalyDetector for iface.
func NewAnomalyDetector(iface string, cfg config.PacketAnomalyConfig, mgr *alerting.Manager) *AnomalyDetector {
	return &AnomalyDetector{
		iface:   iface,
		cfg:     cfg,
		mgr:     mgr,
		fragMap: make(map[ipKey]*fragCounter),
	}
}

// Name returns "packet_anomaly".
func (d *AnomalyDetector) Name() string { return "packet_anomaly" }

// HandlePacket inspects a packet for known anomaly patterns.
func (d *AnomalyDetector) HandlePacket(pkt gopacket.Packet) {
	ts := pkt.Metadata().Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}

	netLayer := pkt.NetworkLayer()
	if netLayer == nil {
		return
	}

	// IPv4 checks
	if ip4Layer := pkt.Layer(layers.LayerTypeIPv4); ip4Layer != nil {
		ip4, _ := ip4Layer.(*layers.IPv4)

		if d.cfg.DetectZeroTTL && ip4.TTL == 0 {
			srcIP := net.IP(ip4.SrcIP).To16()
			a := alerting.Alert{
				Timestamp: ts,
				Interface: d.iface,
				Detector:  d.Name(),
				Severity:  alerting.SeverityWarning,
				SyslogPri: syslog.LOG_WARNING,
				Message:   fmt.Sprintf("Zero-TTL IP packet from %s to %s", ip4.SrcIP, ip4.DstIP),
				Flow: &alerting.Flow{
					SrcIP: srcIP, DstIP: net.IP(ip4.DstIP).To16(), Proto: "ip",
				},
			}
			d.mgr.Submit(a, d.cfg.Cooldown.Duration)
		}

		if d.cfg.DetectFragmentation && (ip4.Flags&layers.IPv4MoreFragments != 0 || ip4.FragOffset > 0) {
			srcKey := toIPKey(ip4.SrcIP)
			srcIP := net.IP(ip4.SrcIP).To16()
			d.mu.Lock()
			if _, ok := d.fragMap[srcKey]; !ok {
				d.fragMap[srcKey] = &fragCounter{}
			}
			fc := d.fragMap[srcKey]
			// Prune before append to prevent unbounded growth under a fragment flood.
			fc.prune(d.cfg.FragmentWindow.Duration, ts)
			if len(fc.times) < maxFragsPerIP {
				fc.times = append(fc.times, ts)
			}
			fc.lastSeen = ts
			cnt := len(fc.times)
			d.mu.Unlock()

			if cnt >= d.cfg.FragmentThreshold {
				a := alerting.Alert{
					Timestamp: ts,
					Interface: d.iface,
					Detector:  d.Name(),
					Severity:  alerting.SeverityWarning,
					SyslogPri: syslog.LOG_WARNING,
					Message: fmt.Sprintf("IP fragmentation flood from %s: %d fragments in %s (threshold: %d)",
						srcIP, cnt, d.cfg.FragmentWindow.Duration, d.cfg.FragmentThreshold),
					Flow: &alerting.Flow{SrcIP: srcIP, Proto: "ip"},
					MeasuredValue: float64(cnt),
					Threshold:     float64(d.cfg.FragmentThreshold),
					Unit:          "fragments",
				}
				d.mgr.Submit(a, d.cfg.Cooldown.Duration)
			}
		}
	}

	// TCP flag checks
	if d.cfg.DetectInvalidFlags {
		if tcpLayer := pkt.Layer(layers.LayerTypeTCP); tcpLayer != nil {
			tcp, _ := tcpLayer.(*layers.TCP)

			var flagDesc string
			switch {
			case tcp.SYN && tcp.FIN:
				flagDesc = "SYN+FIN"
			case tcp.SYN && tcp.RST:
				flagDesc = "SYN+RST"
			case tcp.FIN && tcp.RST:
				flagDesc = "FIN+RST"
			case tcp.SYN && tcp.FIN && tcp.RST && tcp.PSH && tcp.ACK && tcp.URG:
				flagDesc = "all flags set (Christmas tree)"
			case !tcp.SYN && !tcp.ACK && !tcp.FIN && !tcp.RST && !tcp.PSH && !tcp.URG:
				flagDesc = "no flags set (NULL scan)"
			}

			if flagDesc != "" {
				srcIP := net.IP(netLayer.NetworkFlow().Src().Raw()).To16()
				dstIP := net.IP(netLayer.NetworkFlow().Dst().Raw()).To16()
				a := alerting.Alert{
					Timestamp: ts,
					Interface: d.iface,
					Detector:  d.Name(),
					Severity:  alerting.SeverityWarning,
					SyslogPri: syslog.LOG_WARNING,
					Message: fmt.Sprintf("Invalid TCP flags (%s): %s:%d → %s:%d",
						flagDesc, srcIP, tcp.SrcPort, dstIP, tcp.DstPort),
					Flow: &alerting.Flow{
						SrcIP: srcIP, SrcPort: uint16(tcp.SrcPort),
						DstIP: dstIP, DstPort: uint16(tcp.DstPort),
						Proto: "tcp",
					},
				}
				d.mgr.Submit(a, d.cfg.Cooldown.Duration)
			}
		}
	}
}

// EvictStaleEntries removes fragment counters not seen within maxAge.
func (d *AnomalyDetector) EvictStaleEntries(maxAge time.Duration) {
	cutoff := time.Now().Add(-maxAge)
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, fc := range d.fragMap {
		if fc.lastSeen.Before(cutoff) {
			delete(d.fragMap, k)
		}
	}
}
