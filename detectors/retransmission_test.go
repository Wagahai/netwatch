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

func newTestMgr() (*alerting.Manager, *countOutput) {
	mgr := alerting.NewManager("test", time.Second)
	out := &countOutput{}
	mgr.AddOutput(out)
	return mgr, out
}

type countOutput struct {
	count int64
}

func (c *countOutput) Send(_ alerting.Alert) { atomic.AddInt64(&c.count, 1) }
func (c *countOutput) Close()                {}

func (c *countOutput) load() int64 { return atomic.LoadInt64(&c.count) }

func makeTCPPacket(srcIP, dstIP string, srcPort, dstPort uint16, seq uint32, syn, fin bool, payloadLen int) gopacket.Packet {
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
		Seq:     seq,
		SYN:     syn,
		FIN:     fin,
	}
	_ = tcp.SetNetworkLayerForChecksum(&ip)

	payload := make([]byte, payloadLen)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, &eth, &ip, &tcp, gopacket.Payload(payload)); err != nil {
		panic(err)
	}

	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

func TestRetransmissionDetector_NoRetrans(t *testing.T) {
	mgr, out := newTestMgr()
	cfg := config.TCPRetransmissionConfig{
		Enabled:               true,
		PerFlowThreshold:      3,
		Window:                config.Duration{60 * time.Second},
		AggregatePctThreshold: 50.0,
		Cooldown:              config.Duration{time.Second},
	}
	d := NewRetransmissionDetector("eth0", cfg, mgr)

	// Send packets with increasing seq numbers — no retransmissions
	for i := 0; i < 5; i++ {
		pkt := makeTCPPacket("10.0.0.1", "10.0.0.2", 1234, 80, uint32(i*100), false, false, 100)
		d.HandlePacket(pkt)
	}

	if out.load() != 0 {
		t.Errorf("expected 0 alerts, got %d", out.load())
	}
}

func TestRetransmissionDetector_DetectsRetrans(t *testing.T) {
	mgr, out := newTestMgr()
	cfg := config.TCPRetransmissionConfig{
		Enabled:               true,
		PerFlowThreshold:      3,
		Window:                config.Duration{60 * time.Second},
		AggregatePctThreshold: 100.0, // disable aggregate alert
		Cooldown:              config.Duration{time.Millisecond},
	}
	d := NewRetransmissionDetector("eth0", cfg, mgr)

	// First packet — not a retransmission
	pkt := makeTCPPacket("10.0.0.1", "10.0.0.2", 1234, 80, 100, false, false, 100)
	d.HandlePacket(pkt)

	// Send the same seq 4 more times — these are retransmissions
	for i := 0; i < 4; i++ {
		pkt = makeTCPPacket("10.0.0.1", "10.0.0.2", 1234, 80, 100, false, false, 100)
		d.HandlePacket(pkt)
	}

	if out.load() == 0 {
		t.Error("expected retransmission alert, got none")
	}
}

func TestRetransmissionDetector_EvictStale(t *testing.T) {
	mgr, _ := newTestMgr()
	cfg := config.TCPRetransmissionConfig{
		Enabled:               true,
		PerFlowThreshold:      5,
		Window:                config.Duration{60 * time.Second},
		AggregatePctThreshold: 100.0,
		Cooldown:              config.Duration{time.Second},
	}
	d := NewRetransmissionDetector("eth0", cfg, mgr)

	pkt := makeTCPPacket("10.0.0.1", "10.0.0.2", 1234, 80, 1, false, false, 100)
	d.HandlePacket(pkt)

	// Evict with a tiny max age — the flow should be removed
	d.EvictStaleFlows(1 * time.Nanosecond)

	d.mu.Lock()
	n := len(d.flows)
	d.mu.Unlock()

	if n != 0 {
		t.Errorf("expected 0 flows after eviction, got %d", n)
	}
}
