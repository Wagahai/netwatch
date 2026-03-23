package alerting

import (
	"fmt"
	"os"
	"time"
)

// ConsoleOutput writes alerts to stdout (info) or stderr (warning/error).
type ConsoleOutput struct{}

// NewConsoleOutput creates a ConsoleOutput.
func NewConsoleOutput() *ConsoleOutput {
	return &ConsoleOutput{}
}

// Send writes the alert to stdout or stderr based on severity.
func (c *ConsoleOutput) Send(a Alert) {
	ts := a.Timestamp.Format(time.RFC3339)
	line := fmt.Sprintf("%s [%s] [%s] [%s] %s\n", ts, a.Interface, a.Detector, a.Severity, a.Message)
	switch a.Severity {
	case SeverityError, SeverityWarning:
		_, _ = fmt.Fprint(os.Stderr, line)
	default:
		_, _ = fmt.Fprint(os.Stdout, line)
	}
}

// Close is a no-op for the console output.
func (c *ConsoleOutput) Close() {}
