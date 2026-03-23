package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestDefault(t *testing.T) {
	cfg := Default()
	if cfg.AlertCooldown.Duration != 300*time.Second {
		t.Errorf("expected default cooldown 300s, got %s", cfg.AlertCooldown.Duration)
	}
	if !cfg.Detectors.TCPHandshake.Enabled {
		t.Error("expected tcp_handshake enabled by default")
	}
	if cfg.FlowTracking.MaxFlowsPerInterface != 100000 {
		t.Errorf("expected max flows 100000, got %d", cfg.FlowTracking.MaxFlowsPerInterface)
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load("/nonexistent/path/config.yaml")
	if err == nil {
		t.Fatal("expected error loading nonexistent file")
	}
}

func TestLoadValidConfig(t *testing.T) {
	yaml := `
interfaces:
  - name: "eth0"
    snaplen: 128

detectors:
  tcp_handshake:
    enabled: true
    threshold: 500ms
    syn_timeout: 3s
    cooldown: 60s
  tcp_retransmission:
    enabled: false
  rst_flood:
    enabled: true
    rst_threshold: 10
    window: 30s
    cooldown: 60s
  half_open:
    enabled: false
  packet_anomaly:
    enabled: false

flow_tracking:
  max_flows_per_interface: 1000
  flow_max_age: 60s
  cleanup_interval: 10s

alert_cooldown: 60s
`
	f := writeTempYAML(t, yaml)
	cfg, err := Load(f)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Detectors.TCPHandshake.Threshold.Duration != 500*time.Millisecond {
		t.Errorf("expected threshold 500ms, got %s", cfg.Detectors.TCPHandshake.Threshold.Duration)
	}
	if cfg.Detectors.TCPRetransmission.Enabled {
		t.Error("expected tcp_retransmission disabled")
	}
}

func TestValidateNoInterfaces(t *testing.T) {
	cfg := Default()
	cfg.Interfaces = nil
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for no interfaces")
	}
}

func TestValidateInvalidCooldown(t *testing.T) {
	cfg := Default()
	cfg.Interfaces = []InterfaceConfig{{Name: "eth0", Snaplen: 128}}
	cfg.AlertCooldown = Duration{0}
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for zero cooldown")
	}
}

func TestValidateFilterDestination(t *testing.T) {
	tests := []struct {
		dst     string
		wantErr bool
	}{
		{"10.0.0.1", false},
		{"10.0.0.1:443", false},
		{"10.0.0.0/24", false},
		{"not-valid", true},
		{"10.0.0.0/99", true},
	}
	for _, tc := range tests {
		err := validateDestination(tc.dst)
		if (err != nil) != tc.wantErr {
			t.Errorf("validateDestination(%q): wantErr=%v got %v", tc.dst, tc.wantErr, err)
		}
	}
}

func TestDurationUnmarshal(t *testing.T) {
	yaml := `
interfaces:
  - name: "lo"
    snaplen: 64
alert_cooldown: 2m30s
flow_tracking:
  max_flows_per_interface: 500
  flow_max_age: 90s
  cleanup_interval: 15s
`
	f := writeTempYAML(t, yaml)
	cfg, err := Load(f)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	expected := 2*time.Minute + 30*time.Second
	if cfg.AlertCooldown.Duration != expected {
		t.Errorf("expected cooldown %s, got %s", expected, cfg.AlertCooldown.Duration)
	}
}

func TestApplyCLIOverrides(t *testing.T) {
	cfg := Default()
	cfg.Interfaces = []InterfaceConfig{{Name: "eth0"}}
	cfg.ApplyCLIOverrides([]string{"eth1", "eth2"})
	if len(cfg.Interfaces) != 2 {
		t.Fatalf("expected 2 interfaces, got %d", len(cfg.Interfaces))
	}
	if cfg.Interfaces[0].Name != "eth1" {
		t.Errorf("expected eth1, got %s", cfg.Interfaces[0].Name)
	}
}

func writeTempYAML(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp("", "netwatch-test-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(f.Name()) })
	if _, err := f.WriteString(strings.TrimSpace(content)); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return f.Name()
}
