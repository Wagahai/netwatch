// netwatch — Passive Network Anomaly Monitor
//
// Runs as a Linux systemd daemon, capturing network traffic via AF_PACKET
// sockets and alerting on TCP anomalies via syslog, console, and webhooks.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"netwatch/alerting"
	"netwatch/capture"
	"netwatch/config"
	"netwatch/detectors"
	"netwatch/flowtracker"
)

var version = "dev"

func main() {
	var (
		configPath  = flag.String("config", "/etc/netwatch/config.yaml", "config file path")
		verbose     = flag.Bool("verbose", false, "enable stdout/stderr logging")
		dryRun      = flag.Bool("dry-run", false, "validate config, probe interfaces, then exit")
		showVersion = flag.Bool("version", false, "print version and exit")
		ifacesFlag  = flag.String("interfaces", "", "comma-separated list of interfaces (overrides config)")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("netwatch %s\n", version)
		return
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	if *ifacesFlag != "" {
		cfg.ApplyCLIOverrides(strings.Split(*ifacesFlag, ","))
		if err := cfg.Validate(); err != nil {
			log.Fatalf("config error after CLI override: %v", err)
		}
	}

	if *dryRun {
		runDryRun(cfg)
		return
	}

	// Warn if running as root — the recommended deployment uses a dedicated
	// 'netwatch' user with setcap cap_net_raw+ep on the binary.
	if os.Getuid() == 0 {
		log.Printf("warning: running as root (UID 0); consider using a dedicated user with 'setcap cap_net_raw+ep /usr/local/bin/netwatch' instead")
	}

	hostname, err := os.Hostname()
	if err != nil {
		log.Printf("warning: unable to determine hostname: %v", err)
		hostname = "unknown"
	}

	mgr := alerting.NewManager(hostname, cfg.AlertCooldown.Duration)

	syslogOut, err := alerting.NewSyslogOutput()
	if err != nil {
		log.Fatalf("syslog: %v", err)
	}
	mgr.AddOutput(syslogOut)

	if *verbose || cfg.LogStdout {
		mgr.AddOutput(alerting.NewConsoleOutput())
	}

	for _, wh := range cfg.Webhooks {
		mgr.AddOutput(alerting.NewWebhookOutput(wh.URL, wh.Timeout.Duration, wh.Retries))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Launch a goroutine to periodically purge stale dedup entries
	go func() {
		ticker := time.NewTicker(cfg.FlowTracking.CleanupInterval.Duration)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				mgr.PurgeStaleCooldowns()
			}
		}
	}()

	var wg sync.WaitGroup

	for _, ifaceCfg := range cfg.Interfaces {
		ifaceCfg := ifaceCfg // capture loop variable
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := runInterface(ctx, ifaceCfg, cfg, mgr); err != nil {
				log.Printf("interface %s: %v", ifaceCfg.Name, err)
			}
		}()
	}

	// Handle signals
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)

	for sig := range sigCh {
		switch sig {
		case syscall.SIGHUP:
			log.Printf("SIGHUP received: reloading config from %s", *configPath)
			newCfg, err := config.Load(*configPath)
			if err != nil {
				log.Printf("config reload failed: %v — keeping current config", err)
			} else {
				// Full restart of capture goroutines is needed for interface changes.
				// For simplicity, signal shutdown and let systemd/process manager restart.
				log.Printf("config reloaded (restart required for interface changes to take effect)")
				_ = newCfg
			}
		case syscall.SIGTERM, syscall.SIGINT:
			log.Printf("%s received: shutting down", sig)
			cancel()
			wg.Wait()
			mgr.Close()
			return
		}
	}
}

// runInterface sets up detectors and starts packet capture for one interface.
func runInterface(ctx context.Context, ifaceCfg config.InterfaceConfig, cfg *config.Config, mgr *alerting.Manager) error {
	iface := ifaceCfg.Name

	tracker := flowtracker.New(
		iface,
		cfg.FlowTracking.MaxFlowsPerInterface,
		cfg.FlowTracking.FlowMaxAge.Duration,
		cfg.FlowTracking.CleanupInterval.Duration,
	)

	cap := capture.New(ifaceCfg)
	if err := cap.Open(); err != nil {
		return err
	}
	defer cap.Close()

	var dets []detectors.Detector

	if cfg.Detectors.TCPHandshake.Enabled || cfg.Detectors.HalfOpen.Enabled {
		d, err := detectors.NewHandshakeDetector(iface,
			cfg.Detectors.TCPHandshake,
			cfg.Detectors.HalfOpen,
			mgr)
		if err != nil {
			return fmt.Errorf("handshake detector: %w", err)
		}
		dets = append(dets, d)
		tracker.RegisterExpirable(d)
	}

	if cfg.Detectors.TCPRetransmission.Enabled {
		d := detectors.NewRetransmissionDetector(iface, cfg.Detectors.TCPRetransmission, mgr)
		dets = append(dets, d)
		tracker.RegisterEvictable(d)
	}

	if cfg.Detectors.RSTFlood.Enabled {
		d := detectors.NewRSTFloodDetector(iface, cfg.Detectors.RSTFlood, mgr)
		dets = append(dets, d)
		tracker.RegisterRSTEvictable(d)
	}

	if cfg.Detectors.PacketAnomaly.Enabled {
		d := detectors.NewAnomalyDetector(iface, cfg.Detectors.PacketAnomaly, mgr)
		dets = append(dets, d)
		tracker.RegisterRSTEvictable(d)
	}

	for _, d := range dets {
		cap.AddDetector(d)
	}

	tracker.Start()
	defer tracker.Stop()

	log.Printf("netwatch listening on %s (%d detectors)", iface, len(dets))
	return cap.Start(ctx)
}

// runDryRun validates config and probes interfaces without capturing traffic.
func runDryRun(cfg *config.Config) {
	fmt.Printf("netwatch %s — dry-run mode\n\n", version)
	fmt.Printf("Config parsed successfully.\n")
	fmt.Printf("Interfaces: %d\n", len(cfg.Interfaces))
	for _, iface := range cfg.Interfaces {
		fmt.Printf("  - %s (snaplen=%d, bpf=%q)\n", iface.Name, iface.Snaplen, iface.BPFFilter)
	}
	d := cfg.Detectors
	fmt.Printf("Detectors:\n")
	fmt.Printf("  tcp_handshake:      enabled=%v  threshold=%s\n", d.TCPHandshake.Enabled, d.TCPHandshake.Threshold.Duration)
	fmt.Printf("  tcp_retransmission: enabled=%v  per_flow_threshold=%d\n", d.TCPRetransmission.Enabled, d.TCPRetransmission.PerFlowThreshold)
	fmt.Printf("  rst_flood:          enabled=%v  threshold=%d\n", d.RSTFlood.Enabled, d.RSTFlood.RSTThreshold)
	fmt.Printf("  half_open:          enabled=%v  threshold=%d\n", d.HalfOpen.Enabled, d.HalfOpen.HalfOpenThreshold)
	fmt.Printf("  packet_anomaly:     enabled=%v\n", d.PacketAnomaly.Enabled)
	fmt.Printf("Webhooks: %d configured\n", len(cfg.Webhooks))
	fmt.Printf("\nProbing interfaces...\n")

	allOK := true
	for _, iface := range cfg.Interfaces {
		cap := capture.New(iface)
		if err := cap.Open(); err != nil {
			fmt.Printf("  FAIL %s: %v\n", iface.Name, err)
			allOK = false
			continue
		}
		cap.Close()
		fmt.Printf("  OK   %s\n", iface.Name)
	}

	if !allOK {
		fmt.Println("\ndry-run: one or more interfaces failed to open.")
		os.Exit(1)
	}
	fmt.Println("\ndry-run: all interfaces OK.")
}
