// Package capture opens AF_PACKET raw sockets and fans packets out to detectors.
// Uses golang.org/x/sys/unix directly — no libpcap, no CGO.
package capture

import (
	"context"
	"fmt"
	"log"
	"math/bits"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"

	"netwatch/config"
	"netwatch/detectors"
)

// maxSnaplen is the upper bound accepted for the snaplen config value.
// Ethernet MTU is 1500; jumbo frames up to 9000; 65535 is the IP max.
const maxSnaplen = 65535

// htons converts a uint16 from host to network byte order without unsafe.
func htons(i uint16) uint16 { return bits.ReverseBytes16(i) }

// Interface captures packets from a single network interface and dispatches them
// to all registered detectors.
type Interface struct {
	name      string
	snaplen   int
	bpfFilter string
	fd        int
	dets      []detectors.Detector
}

// New creates an Interface from the given config. Call Open then Start to capture.
func New(cfg config.InterfaceConfig) *Interface {
	return &Interface{
		name:      cfg.Name,
		snaplen:   cfg.Snaplen,
		bpfFilter: cfg.BPFFilter,
		fd:        -1,
	}
}

// AddDetector registers a detector to receive packets from this interface.
func (c *Interface) AddDetector(d detectors.Detector) {
	c.dets = append(c.dets, d)
}

// Open creates the AF_PACKET raw socket and binds it to the interface.
// Requires CAP_NET_RAW or root privileges.
func (c *Interface) Open() error {
	if c.snaplen <= 0 || c.snaplen > maxSnaplen {
		c.snaplen = 128
	}

	// AF_PACKET/SOCK_RAW receives all Ethernet frames including the header.
	// htons(ETH_P_ALL) captures every protocol.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("creating AF_PACKET socket on %s: %w (requires CAP_NET_RAW)", c.name, err)
	}

	iface, err := net.InterfaceByName(c.name)
	if err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("interface %s: %w", c.name, err)
	}

	if err := unix.Bind(fd, &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ALL),
		Ifindex:  iface.Index,
	}); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("binding AF_PACKET on %s: %w", c.name, err)
	}

	// Enlarge the receive buffer to reduce packet drops under load.
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 8*1024*1024); err != nil {
		log.Printf("[%s] warning: SO_RCVBUF: %v", c.name, err)
	}

	if c.bpfFilter != "" {
		log.Printf("[%s] BPF filter %q requested; kernel-level BPF from string requires libpcap — filter skipped (no-CGO build)", c.name, c.bpfFilter)
	}

	c.fd = fd
	return nil
}

// Close releases the AF_PACKET socket.
func (c *Interface) Close() {
	if c.fd >= 0 {
		_ = unix.Close(c.fd)
		c.fd = -1
	}
}

// Start reads packets in a loop until ctx is cancelled, dispatching each packet
// to all registered detectors. Blocks until done.
func (c *Interface) Start(ctx context.Context) error {
	if c.fd < 0 {
		return fmt.Errorf("capture on %s: not opened", c.name)
	}

	// Set a short receive timeout so we can poll ctx.Done() periodically.
	tv := unix.Timeval{Sec: 0, Usec: 100_000} // 100 ms
	if err := unix.SetsockoptTimeval(c.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		log.Printf("[%s] warning: SO_RCVTIMEO: %v", c.name, err)
	}

	// Use at least 256 bytes to always capture full TCP+IP+Ethernet headers.
	bufSize := c.snaplen
	if bufSize < 256 {
		bufSize = 256
	}
	buf := make([]byte, bufSize)

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		n, _, err := unix.Recvfrom(c.fd, buf, 0)
		if err != nil {
			if isRetryable(err) {
				continue
			}
			select {
			case <-ctx.Done():
				return nil
			default:
				return fmt.Errorf("reading from %s: %w", c.name, err)
			}
		}
		if n == 0 {
			continue
		}

		// Copy so each packet's data is independent (detectors may retain slices).
		data := make([]byte, n)
		copy(data, buf[:n])

		pkt := gopacket.NewPacket(data, layers.LinkTypeEthernet, gopacket.DecodeOptions{
			Lazy:   true,
			NoCopy: true,
		})

		for _, d := range c.dets {
			d.HandlePacket(pkt)
		}
	}
}

// isRetryable returns true for errors that should cause the read to be retried:
// - EAGAIN / EWOULDBLOCK: SO_RCVTIMEO expired with no packet ready
// - EINTR: syscall interrupted by a signal (e.g. SIGHUP delivery); safe to retry
func isRetryable(err error) bool {
	return err == unix.EAGAIN || err == unix.EWOULDBLOCK || err == unix.EINTR
}
