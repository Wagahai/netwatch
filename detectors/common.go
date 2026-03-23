// Package detectors provides network anomaly detection implementations.
package detectors

import (
	"github.com/google/gopacket"
)

// Detector is the interface implemented by each anomaly detection module.
type Detector interface {
	// Name returns the detector's canonical name used in alerts.
	Name() string
	// HandlePacket processes a single captured packet.
	HandlePacket(pkt gopacket.Packet)
}

// FlowKey uniquely identifies a TCP/IP flow by its 5-tuple.
// Fixed-size arrays are used so the struct is directly usable as a map key.
type FlowKey struct {
	Proto   uint8
	SrcIP   [16]byte
	SrcPort uint16
	DstIP   [16]byte
	DstPort uint16
}

// MakeFlowKey constructs a FlowKey from raw IP and port values.
// ip slices are copied into 16-byte arrays (works for both IPv4 and IPv6).
func MakeFlowKey(proto uint8, srcIP []byte, srcPort uint16, dstIP []byte, dstPort uint16) FlowKey {
	var k FlowKey
	k.Proto = proto
	k.SrcPort = srcPort
	k.DstPort = dstPort
	copy(k.SrcIP[:], srcIP)
	copy(k.DstIP[:], dstIP)
	return k
}
