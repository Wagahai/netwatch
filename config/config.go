// Package config handles loading and validating the netwatch YAML configuration.
package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration wraps time.Duration to support YAML unmarshaling of strings like "1000ms", "5s".
type Duration struct {
	time.Duration
}

// UnmarshalYAML parses a duration string from YAML.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	dur, err := time.ParseDuration(value.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", value.Value, err)
	}
	d.Duration = dur
	return nil
}

// MarshalYAML encodes a Duration back to a string.
func (d Duration) MarshalYAML() (interface{}, error) {
	return d.Duration.String(), nil
}

// Config is the top-level netwatch configuration.
type Config struct {
	LogStdout     bool              `yaml:"log_stdout"`
	AlertCooldown Duration          `yaml:"alert_cooldown"`
	Interfaces    []InterfaceConfig `yaml:"interfaces"`
	Detectors     DetectorConfig    `yaml:"detectors"`
	FlowTracking  FlowTrackingConfig `yaml:"flow_tracking"`
	Webhooks      []WebhookConfig   `yaml:"webhooks"`
}

// InterfaceConfig describes a network interface to capture on.
type InterfaceConfig struct {
	Name      string `yaml:"name"`
	BPFFilter string `yaml:"bpf_filter"`
	Snaplen   int    `yaml:"snaplen"`
}

// DetectorConfig groups all detector sub-configs.
type DetectorConfig struct {
	TCPHandshake      TCPHandshakeConfig      `yaml:"tcp_handshake"`
	TCPRetransmission TCPRetransmissionConfig `yaml:"tcp_retransmission"`
	RSTFlood          RSTFloodConfig          `yaml:"rst_flood"`
	HalfOpen          HalfOpenConfig          `yaml:"half_open"`
	PacketAnomaly     PacketAnomalyConfig     `yaml:"packet_anomaly"`
}

// TCPHandshakeConfig configures the TCP handshake latency detector.
type TCPHandshakeConfig struct {
	Enabled            bool     `yaml:"enabled"`
	Threshold          Duration `yaml:"threshold"`
	SYNTimeout         Duration `yaml:"syn_timeout"`
	FilterDestinations []string `yaml:"filter_destinations"`
	Cooldown           Duration `yaml:"cooldown"`
}

// TCPRetransmissionConfig configures the TCP retransmission detector.
type TCPRetransmissionConfig struct {
	Enabled               bool     `yaml:"enabled"`
	PerFlowThreshold      int      `yaml:"per_flow_threshold"`
	Window                Duration `yaml:"window"`
	AggregatePctThreshold float64  `yaml:"aggregate_pct_threshold"`
	Cooldown              Duration `yaml:"cooldown"`
}

// RSTFloodConfig configures the RST flood detector.
type RSTFloodConfig struct {
	Enabled      bool     `yaml:"enabled"`
	RSTThreshold int      `yaml:"rst_threshold"`
	Window       Duration `yaml:"window"`
	Cooldown     Duration `yaml:"cooldown"`
}

// HalfOpenConfig configures the half-open connection detector.
type HalfOpenConfig struct {
	Enabled           bool     `yaml:"enabled"`
	HalfOpenThreshold int      `yaml:"halfopen_threshold"`
	ACKTimeout        Duration `yaml:"ack_timeout"`
	Cooldown          Duration `yaml:"cooldown"`
}

// PacketAnomalyConfig configures the packet anomaly detector.
type PacketAnomalyConfig struct {
	Enabled             bool     `yaml:"enabled"`
	DetectInvalidFlags  bool     `yaml:"detect_invalid_flags"`
	DetectZeroTTL       bool     `yaml:"detect_zero_ttl"`
	DetectFragmentation bool     `yaml:"detect_fragmentation"`
	FragmentThreshold   int      `yaml:"fragment_threshold"`
	FragmentWindow      Duration `yaml:"fragment_window"`
	Cooldown            Duration `yaml:"cooldown"`
}

// FlowTrackingConfig controls global flow table limits.
type FlowTrackingConfig struct {
	MaxFlowsPerInterface int      `yaml:"max_flows_per_interface"`
	FlowMaxAge           Duration `yaml:"flow_max_age"`
	CleanupInterval      Duration `yaml:"cleanup_interval"`
}

// WebhookConfig describes a webhook endpoint to POST alerts to.
type WebhookConfig struct {
	URL     string   `yaml:"url"`
	Timeout Duration `yaml:"timeout"`
	Retries int      `yaml:"retries"`
}

// Default returns a Config pre-populated with all default values.
func Default() *Config {
	return &Config{
		AlertCooldown: Duration{300 * time.Second},
		Detectors: DetectorConfig{
			TCPHandshake: TCPHandshakeConfig{
				Enabled:    true,
				Threshold:  Duration{1000 * time.Millisecond},
				SYNTimeout: Duration{5000 * time.Millisecond},
				Cooldown:   Duration{300 * time.Second},
			},
			TCPRetransmission: TCPRetransmissionConfig{
				Enabled:               true,
				PerFlowThreshold:      5,
				Window:                Duration{60 * time.Second},
				AggregatePctThreshold: 5.0,
				Cooldown:              Duration{300 * time.Second},
			},
			RSTFlood: RSTFloodConfig{
				Enabled:      true,
				RSTThreshold: 50,
				Window:       Duration{60 * time.Second},
				Cooldown:     Duration{300 * time.Second},
			},
			HalfOpen: HalfOpenConfig{
				Enabled:           true,
				HalfOpenThreshold: 20,
				ACKTimeout:        Duration{5000 * time.Millisecond},
				Cooldown:          Duration{300 * time.Second},
			},
			PacketAnomaly: PacketAnomalyConfig{
				Enabled:             true,
				DetectInvalidFlags:  true,
				DetectZeroTTL:       true,
				DetectFragmentation: true,
				FragmentThreshold:   100,
				FragmentWindow:      Duration{60 * time.Second},
				Cooldown:            Duration{600 * time.Second},
			},
		},
		FlowTracking: FlowTrackingConfig{
			MaxFlowsPerInterface: 100000,
			FlowMaxAge:           Duration{120 * time.Second},
			CleanupInterval:      Duration{30 * time.Second},
		},
	}
}

// Load reads path and parses it into a Config, applying defaults for unset values.
func Load(path string) (*Config, error) {
	cfg := Default()

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config %q: %w", path, err)
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing config %q: %w", path, err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// Validate returns an error if any required field is missing or invalid.
func (c *Config) Validate() error {
	if len(c.Interfaces) == 0 {
		return fmt.Errorf("config: at least one interface must be configured under 'interfaces'")
	}

	for i, iface := range c.Interfaces {
		if iface.Name == "" {
			return fmt.Errorf("config: interfaces[%d].name is required", i)
		}
		if c.Interfaces[i].Snaplen == 0 {
			c.Interfaces[i].Snaplen = 128
		}
	}

	if c.AlertCooldown.Duration <= 0 {
		return fmt.Errorf("config: alert_cooldown must be a positive duration")
	}

	d := &c.Detectors

	if d.TCPHandshake.Enabled {
		if d.TCPHandshake.Threshold.Duration <= 0 {
			return fmt.Errorf("config: detectors.tcp_handshake.threshold must be a positive duration")
		}
		if d.TCPHandshake.SYNTimeout.Duration <= 0 {
			return fmt.Errorf("config: detectors.tcp_handshake.syn_timeout must be a positive duration")
		}
		for _, dst := range d.TCPHandshake.FilterDestinations {
			if err := validateDestination(dst); err != nil {
				return fmt.Errorf("config: detectors.tcp_handshake.filter_destinations: %w", err)
			}
		}
		if d.TCPHandshake.Cooldown.Duration == 0 {
			d.TCPHandshake.Cooldown = c.AlertCooldown
		}
	}

	if d.TCPRetransmission.Enabled {
		if d.TCPRetransmission.PerFlowThreshold <= 0 {
			return fmt.Errorf("config: detectors.tcp_retransmission.per_flow_threshold must be positive")
		}
		if d.TCPRetransmission.Window.Duration <= 0 {
			return fmt.Errorf("config: detectors.tcp_retransmission.window must be a positive duration")
		}
		if d.TCPRetransmission.AggregatePctThreshold < 0 || d.TCPRetransmission.AggregatePctThreshold > 100 {
			return fmt.Errorf("config: detectors.tcp_retransmission.aggregate_pct_threshold must be between 0 and 100")
		}
		if d.TCPRetransmission.Cooldown.Duration == 0 {
			d.TCPRetransmission.Cooldown = c.AlertCooldown
		}
	}

	if d.RSTFlood.Enabled {
		if d.RSTFlood.RSTThreshold <= 0 {
			return fmt.Errorf("config: detectors.rst_flood.rst_threshold must be positive")
		}
		if d.RSTFlood.Window.Duration <= 0 {
			return fmt.Errorf("config: detectors.rst_flood.window must be a positive duration")
		}
		if d.RSTFlood.Cooldown.Duration == 0 {
			d.RSTFlood.Cooldown = c.AlertCooldown
		}
	}

	if d.HalfOpen.Enabled {
		if d.HalfOpen.HalfOpenThreshold <= 0 {
			return fmt.Errorf("config: detectors.half_open.halfopen_threshold must be positive")
		}
		if d.HalfOpen.ACKTimeout.Duration <= 0 {
			return fmt.Errorf("config: detectors.half_open.ack_timeout must be a positive duration")
		}
		if d.HalfOpen.Cooldown.Duration == 0 {
			d.HalfOpen.Cooldown = c.AlertCooldown
		}
	}

	if d.PacketAnomaly.Enabled {
		if d.PacketAnomaly.FragmentThreshold <= 0 {
			return fmt.Errorf("config: detectors.packet_anomaly.fragment_threshold must be positive")
		}
		if d.PacketAnomaly.FragmentWindow.Duration <= 0 {
			return fmt.Errorf("config: detectors.packet_anomaly.fragment_window must be a positive duration")
		}
		if d.PacketAnomaly.Cooldown.Duration == 0 {
			d.PacketAnomaly.Cooldown = c.AlertCooldown
		}
	}

	if c.FlowTracking.MaxFlowsPerInterface <= 0 {
		return fmt.Errorf("config: flow_tracking.max_flows_per_interface must be positive")
	}
	if c.FlowTracking.FlowMaxAge.Duration <= 0 {
		return fmt.Errorf("config: flow_tracking.flow_max_age must be a positive duration")
	}
	if c.FlowTracking.CleanupInterval.Duration <= 0 {
		return fmt.Errorf("config: flow_tracking.cleanup_interval must be a positive duration")
	}

	for i, wh := range c.Webhooks {
		if wh.URL == "" {
			return fmt.Errorf("config: webhooks[%d].url is required", i)
		}
		u, err := url.Parse(wh.URL)
		if err != nil {
			return fmt.Errorf("config: webhooks[%d].url is not a valid URL: %w", i, err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("config: webhooks[%d].url must use http or https scheme (got %q)", i, u.Scheme)
		}
		if c.Webhooks[i].Timeout.Duration == 0 {
			c.Webhooks[i].Timeout = Duration{5 * time.Second}
		}
	}

	return nil
}

// ApplyCLIOverrides replaces interface list if --interfaces flag was provided.
func (c *Config) ApplyCLIOverrides(interfaces []string) {
	if len(interfaces) == 0 {
		return
	}
	ifaces := make([]InterfaceConfig, 0, len(interfaces))
	for _, name := range interfaces {
		name = strings.TrimSpace(name)
		if name != "" {
			ifaces = append(ifaces, InterfaceConfig{
				Name:    name,
				Snaplen: 128,
			})
		}
	}
	c.Interfaces = ifaces
}

// validateDestination checks that a filter_destinations entry is a valid IP, IP:port, or CIDR.
func validateDestination(dst string) error {
	// Try CIDR first
	if strings.Contains(dst, "/") {
		_, _, err := net.ParseCIDR(dst)
		if err != nil {
			return fmt.Errorf("invalid destination %q: not a valid CIDR", dst)
		}
		return nil
	}
	// Try host:port
	host, _, err := net.SplitHostPort(dst)
	if err == nil {
		if net.ParseIP(host) == nil {
			return fmt.Errorf("invalid destination %q: invalid IP in host:port", dst)
		}
		return nil
	}
	// Plain IP
	if net.ParseIP(dst) == nil {
		return fmt.Errorf("invalid destination %q: not a valid IP, IP:port, or CIDR", dst)
	}
	return nil
}
