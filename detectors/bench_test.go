package detectors

import (
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"netwatch/alerting"
	"netwatch/config"
)

func makeTCPPacketRST(srcIP, dstIP string, srcPort, dstPort uint16) gopacket.Packet {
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
	}
	_ = tcp.SetNetworkLayerForChecksum(&ip)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, &eth, &ip, &tcp); err != nil {
		panic(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// BenchmarkRetransmissionHandlePacket measures retransmission detector throughput.
// Target: >10,000 packets/sec (should comfortably exceed this).
// Uses a 1ms window so the seqs ring is pruned on each call — steady-state measurement.
func BenchmarkRetransmissionHandlePacket(b *testing.B) {
	mgr := alerting.NewManager("bench", time.Hour)
	cfg := config.TCPRetransmissionConfig{
		Enabled:               true,
		PerFlowThreshold:      1000000,
		Window:                config.Duration{time.Millisecond}, // short window → steady-state
		AggregatePctThreshold: 100.0,
		Cooldown:              config.Duration{time.Hour},
	}
	d := NewRetransmissionDetector("eth0", cfg, mgr)
	// Use unique seq numbers to avoid retransmission alerts inflating latency
	pkt := makeTCPPacket("10.0.0.1", "10.0.0.2", 1234, 80, 42, false, false, 100)

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		d.HandlePacket(pkt)
	}
}

// BenchmarkRSTFloodHandlePacket measures RST flood detector throughput.
func BenchmarkRSTFloodHandlePacket(b *testing.B) {
	mgr := alerting.NewManager("bench", time.Hour)
	cfg := config.RSTFloodConfig{
		Enabled:      true,
		RSTThreshold: 1000000,
		Window:       config.Duration{time.Millisecond}, // short window → steady-state
		Cooldown:     config.Duration{time.Hour},
	}
	d := NewRSTFloodDetector("eth0", cfg, mgr)
	pkt := makeTCPPacketRST("10.0.0.1", "10.0.0.2", 1234, 80)

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		d.HandlePacket(pkt)
	}
}

// BenchmarkAnomalyHandlePacket measures anomaly detector throughput.
func BenchmarkAnomalyHandlePacket(b *testing.B) {
	mgr := alerting.NewManager("bench", time.Hour)
	cfg := config.PacketAnomalyConfig{
		Enabled:             true,
		DetectInvalidFlags:  true,
		DetectZeroTTL:       true,
		DetectFragmentation: true,
		FragmentThreshold:   1000000,
		FragmentWindow:      config.Duration{60 * time.Second},
		Cooldown:            config.Duration{time.Hour},
	}
	d := NewAnomalyDetector("eth0", cfg, mgr)
	pkt := makeTCPPacket("10.0.0.1", "10.0.0.2", 1234, 80, 42, false, false, 100)

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		d.HandlePacket(pkt)
	}
}
