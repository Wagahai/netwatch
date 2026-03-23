package alerting

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"
)

// webhookPayload is the JSON body sent to webhook endpoints.
type webhookPayload struct {
	Timestamp     time.Time `json:"timestamp"`
	Hostname      string    `json:"hostname"`
	Interface     string    `json:"interface"`
	Detector      string    `json:"detector"`
	Severity      string    `json:"severity"`
	Message       string    `json:"message"`
	Flow          *Flow     `json:"flow,omitempty"`
	MeasuredValue float64   `json:"measured_value,omitempty"`
	Threshold     float64   `json:"threshold,omitempty"`
	Unit          string    `json:"unit,omitempty"`
}

// WebhookOutput asynchronously POSTs alerts to an HTTP endpoint.
type WebhookOutput struct {
	url     string
	retries int
	client  *http.Client
	queue   chan Alert
	done    chan struct{}
}

// NewWebhookOutput creates a WebhookOutput and starts its dispatch goroutine.
func NewWebhookOutput(url string, timeout time.Duration, retries int) *WebhookOutput {
	w := &WebhookOutput{
		url:     url,
		retries: retries,
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
				},
			},
		},
		queue: make(chan Alert, 256),
		done:  make(chan struct{}),
	}
	go w.run()
	return w
}

// Send enqueues the alert for async delivery. Drops and logs to stderr if the queue is full.
func (w *WebhookOutput) Send(a Alert) {
	select {
	case w.queue <- a:
	default:
		// Queue full — drop rather than block packet processing, but log the loss.
		log.Printf("webhook: queue full, dropping alert: [%s] %s", a.Severity, a.Message)
	}
}

// Close drains the queue and shuts down the dispatch goroutine.
func (w *WebhookOutput) Close() {
	close(w.queue)
	<-w.done
}

func (w *WebhookOutput) run() {
	defer close(w.done)
	for a := range w.queue {
		w.post(a)
	}
}

func (w *WebhookOutput) post(a Alert) {
	payload := webhookPayload{
		Timestamp:     a.Timestamp,
		Hostname:      a.Hostname,
		Interface:     a.Interface,
		Detector:      a.Detector,
		Severity:      string(a.Severity),
		Message:       a.Message,
		Flow:          a.Flow,
		MeasuredValue: a.MeasuredValue,
		Threshold:     a.Threshold,
		Unit:          a.Unit,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		log.Printf("webhook: marshal error: %v", err)
		return
	}

	attempts := w.retries + 1
	for i := 0; i < attempts; i++ {
		if err := w.doPost(body); err != nil {
			log.Printf("webhook: POST to %s failed (attempt %d/%d): %v", w.url, i+1, attempts, err)
			continue
		}
		return
	}
}

func (w *WebhookOutput) doPost(body []byte) error {
	resp, err := w.client.Post(w.url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
