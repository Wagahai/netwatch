package detectors

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"netwatch/alerting"
	"netwatch/config"
)

// captureAlerts collects every alert sent to it.
type captureAlerts struct {
	alerts []alerting.Alert
	count  int64
}

func (c *captureAlerts) Send(a alerting.Alert) {
	atomic.AddInt64(&c.count, 1)
	c.alerts = append(c.alerts, a)
}
func (c *captureAlerts) Close() {}

func newRSTTestMgr() (*alerting.Manager, *captureAlerts) {
	mgr := alerting.NewManager("test", time.Millisecond)
	out := &captureAlerts{}
	mgr.AddOutput(out)
	return mgr, out
}

func makeRSTDetector(t *testing.T, localIP string) *RSTFloodDetector {
	t.Helper()
	mgr, _ := newRSTTestMgr()
	cfg := config.RSTFloodConfig{
		Enabled:      true,
		RSTThreshold: 3,
		Window:       config.Duration{60 * time.Second},
		Cooldown:     config.Duration{time.Millisecond},
	}
	d := NewRSTFloodDetector("eth0", cfg, mgr)
	// Override localIPs with the test IP so we don't depend on a real interface.
	if localIP != "" {
		ip := net.ParseIP(localIP)
		d.localIPs = map[ipKey]bool{ipKeyFromNetIP(ip): true}
	}
	return d
}

func makeRSTDetectorWithOutput(localIP string, threshold int) (*RSTFloodDetector, *captureAlerts) {
	mgr := alerting.NewManager("test", time.Millisecond)
	out := &captureAlerts{}
	mgr.AddOutput(out)
	cfg := config.RSTFloodConfig{
		Enabled:      true,
		RSTThreshold: threshold,
		Window:       config.Duration{60 * time.Second},
		Cooldown:     config.Duration{time.Millisecond},
	}
	d := NewRSTFloodDetector("eth0", cfg, mgr)
	if localIP != "" {
		ip := net.ParseIP(localIP)
		d.localIPs = map[ipKey]bool{ipKeyFromNetIP(ip): true}
	}
	return d, out
}

func makeSYNPacket(srcIP, dstIP string, srcPort, dstPort uint16) gopacket.Packet {
	eth := layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    net.ParseIP(srcIP).To4(),
		DstIP:    net.ParseIP(dstIP).To4(),
	}
	tcp := layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		SYN:     true,
	}
	_ = tcp.SetNetworkLayerForChecksum(&ip)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, &eth, &ip, &tcp); err != nil {
		panic(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

func makeRSTPacket(srcIP, dstIP string, srcPort, dstPort uint16) gopacket.Packet {
	eth := layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    net.ParseIP(srcIP).To4(),
		DstIP:    net.ParseIP(dstIP).To4(),
	}
	tcp := layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		RST:     true,
		ACK:     true,
	}
	_ = tcp.SetNetworkLayerForChecksum(&ip)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, &eth, &ip, &tcp); err != nil {
		panic(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// TestRSTFlood_ReactiveRST verifies that outbound RSTs from a local IP that correlate
// with inbound SYNs from the same remote IP are classified at INFO severity.
func TestRSTFlood_ReactiveRST(t *testing.T) {
	const localIP = "10.0.0.1"
	const remoteIP = "203.0.113.5" // RFC 5737 documentation range
	const threshold = 3

	d, out := makeRSTDetectorWithOutput(localIP, threshold)

	// Remote IP sends SYNs to our local IP (port scan / connection attempts).
	for i := 0; i < 5; i++ {
		d.HandlePacket(makeSYNPacket(remoteIP, localIP, uint16(40000+i), uint16(1000+i)))
	}

	// Local IP sends RSTs back (kernel's closed-port responses) — exceed threshold.
	for i := 0; i < threshold+1; i++ {
		d.HandlePacket(makeRSTPacket(localIP, remoteIP, uint16(1000+i), uint16(40000+i)))
	}

	if atomic.LoadInt64(&out.count) == 0 {
		t.Fatal("expected at least one alert, got none")
	}

	for _, a := range out.alerts {
		if a.Severity != alerting.SeverityInfo {
			t.Errorf("reactive RST alert should be SeverityInfo, got %q: %s", a.Severity, a.Message)
		}
	}
}

// TestRSTFlood_NonReactiveRST verifies that an outbound RST burst from a local IP
// with no prior inbound SYNs from the destination stays at WARNING severity.
func TestRSTFlood_NonReactiveRST(t *testing.T) {
	const localIP = "10.0.0.1"
	const remoteIP = "203.0.113.5"
	const threshold = 3

	d, out := makeRSTDetectorWithOutput(localIP, threshold)

	// No inbound SYNs from remoteIP. Local IP sends RSTs with no correlation.
	for i := 0; i < threshold+1; i++ {
		d.HandlePacket(makeRSTPacket(localIP, remoteIP, uint16(1000+i), uint16(40000+i)))
	}

	if atomic.LoadInt64(&out.count) == 0 {
		t.Fatal("expected at least one alert, got none")
	}

	for _, a := range out.alerts {
		if a.Severity == alerting.SeverityInfo {
			t.Errorf("non-reactive RST should not be SeverityInfo; got %q: %s", a.Severity, a.Message)
		}
	}
}

// TestRSTFlood_InboundRSTAlwaysWarning verifies that RSTs arriving at a local IP
// (inbound direction) are never downgraded to INFO, even if there is local SYN activity.
func TestRSTFlood_InboundRSTAlwaysWarning(t *testing.T) {
	const localIP = "10.0.0.1"
	const remoteIP = "203.0.113.5"
	const threshold = 3

	d, out := makeRSTDetectorWithOutput(localIP, threshold)

	// Remote IP floods us with RSTs (resetting connections we may have established).
	for i := 0; i < threshold+1; i++ {
		d.HandlePacket(makeRSTPacket(remoteIP, localIP, uint16(40000+i), uint16(80)))
	}

	if atomic.LoadInt64(&out.count) == 0 {
		t.Fatal("expected at least one alert, got none")
	}

	for _, a := range out.alerts {
		if a.Severity == alerting.SeverityInfo {
			t.Errorf("inbound RST flood should not be SeverityInfo; got %q: %s", a.Severity, a.Message)
		}
	}
}

// TestRSTFlood_NoLocalIPsFallsBack verifies that when localIPs is empty (interface
// has no IPs, e.g. a bridge in monitor mode), we fall back to existing behaviour.
func TestRSTFlood_NoLocalIPsFallsBack(t *testing.T) {
	d, out := makeRSTDetectorWithOutput("", 3)
	// Empty localIPs — directional classification disabled.

	// Inbound SYNs from some remote IP
	for i := 0; i < 5; i++ {
		d.HandlePacket(makeSYNPacket("203.0.113.5", "10.0.0.1", uint16(40000+i), 80))
	}

	// RST burst from same direction
	for i := 0; i < 4; i++ {
		d.HandlePacket(makeRSTPacket("10.0.0.1", "203.0.113.5", uint16(80), uint16(40000+i)))
	}

	// Should still alert, and never at INFO (no local IP knowledge).
	if atomic.LoadInt64(&out.count) == 0 {
		t.Fatal("expected at least one alert")
	}
	for _, a := range out.alerts {
		if a.Severity == alerting.SeverityInfo {
			t.Errorf("with empty localIPs, severity should not be INFO; got %q: %s", a.Severity, a.Message)
		}
	}
}

// TestRSTFlood_SYNsFromDifferentIPsDontCorrelate verifies that inbound SYNs from IP A
// do not cause RSTs toward IP B to be classified as reactive.
func TestRSTFlood_SYNsFromDifferentIPsDontCorrelate(t *testing.T) {
	const localIP = "10.0.0.1"
	const scannerIP = "203.0.113.5"
	const otherIP = "198.51.100.7" // different remote IP

	d, out := makeRSTDetectorWithOutput(localIP, 3)

	// Scanner sends SYNs to us.
	for i := 0; i < 5; i++ {
		d.HandlePacket(makeSYNPacket(scannerIP, localIP, uint16(40000+i), 80))
	}

	// RST burst goes to a DIFFERENT IP (not the scanner).
	for i := 0; i < 4; i++ {
		d.HandlePacket(makeRSTPacket(localIP, otherIP, uint16(80), uint16(50000+i)))
	}

	if atomic.LoadInt64(&out.count) == 0 {
		t.Fatal("expected at least one alert")
	}
	for _, a := range out.alerts {
		if a.Severity == alerting.SeverityInfo {
			t.Errorf("RSTs to unrelated IP should not be reactive-INFO; got %q: %s", a.Severity, a.Message)
		}
	}
}
