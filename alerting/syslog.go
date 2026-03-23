package alerting

import (
	"fmt"
	"log"
	"log/syslog"
)

// SyslogOutput writes alerts to the local syslog daemon.
type SyslogOutput struct {
	w *syslog.Writer
}

// NewSyslogOutput opens a syslog connection with facility LOG_DAEMON and tag "netwatch".
func NewSyslogOutput() (*SyslogOutput, error) {
	w, err := syslog.New(syslog.LOG_DAEMON|syslog.LOG_WARNING, "netwatch")
	if err != nil {
		return nil, fmt.Errorf("opening syslog: %w", err)
	}
	return &SyslogOutput{w: w}, nil
}

// Send writes the alert to syslog at the appropriate severity.
func (s *SyslogOutput) Send(a Alert) {
	msg := fmt.Sprintf("[%s] [%s] [%s] %s", a.Interface, a.Detector, a.Severity, a.Message)

	pri := a.SyslogPri
	if pri == 0 {
		switch a.Severity {
		case SeverityError:
			pri = syslog.LOG_ERR
		default:
			pri = syslog.LOG_WARNING
		}
	}

	switch pri {
	case syslog.LOG_ERR:
		_ = s.w.Err(msg)
	case syslog.LOG_WARNING:
		_ = s.w.Warning(msg)
	default:
		_ = s.w.Info(msg)
	}
}

// Close closes the syslog connection.
func (s *SyslogOutput) Close() {
	if err := s.w.Close(); err != nil {
		log.Printf("syslog: close error: %v", err)
	}
}
