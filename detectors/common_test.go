package detectors

import (
	"testing"
)

func TestMakeFlowKey(t *testing.T) {
	ipv4A := []byte{10, 0, 0, 1}
	ipv4B := []byte{10, 0, 0, 2}

	k1 := MakeFlowKey(6, ipv4A, 1234, ipv4B, 443)
	k2 := MakeFlowKey(6, ipv4A, 1234, ipv4B, 443)
	k3 := MakeFlowKey(6, ipv4A, 1235, ipv4B, 443)

	if k1 != k2 {
		t.Error("identical keys should be equal")
	}
	if k1 == k3 {
		t.Error("keys with different src port should not be equal")
	}
}

func TestFlowKeyMapUsable(t *testing.T) {
	m := make(map[FlowKey]int)
	k := MakeFlowKey(6, []byte{192, 168, 1, 1}, 5000, []byte{8, 8, 8, 8}, 80)
	m[k] = 42
	if m[k] != 42 {
		t.Errorf("expected 42, got %d", m[k])
	}
}

func TestFlowKeyIPv6(t *testing.T) {
	ipv6A := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	ipv6B := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	k1 := MakeFlowKey(6, ipv6A, 443, ipv6B, 80)
	k2 := MakeFlowKey(6, ipv6A, 443, ipv6B, 80)
	if k1 != k2 {
		t.Error("IPv6 keys should be equal")
	}
}
