package main

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	alertQueueCap       = 128
	defaultAlertTimeout = 5000 * time.Millisecond
)

// alertEvent is strictly zero-plaintext (ADR-0005): no original values,
// snippets, or secret header values are ever emitted.
type alertEvent struct {
	Plugin    string         `json:"plugin"`
	Event     string         `json:"event"` // block, warn, or error
	Timestamp string         `json:"timestamp"`
	RequestID string         `json:"request_id,omitempty"`
	Caller    string         `json:"caller,omitempty"`
	Model     string         `json:"model,omitempty"`
	Format    string         `json:"format,omitempty"`
	Reason    string         `json:"reason,omitempty"`
	Counts    map[string]int `json:"counts,omitempty"`
	Paths     []string       `json:"paths,omitempty"`
}

type alertStatus struct {
	Enabled   bool     `json:"enabled"`
	Events    []string `json:"events,omitempty"`
	TimeoutMS int      `json:"timeout_ms,omitempty"`
	Sent      int64    `json:"sent"`
	Failed    int64    `json:"failed"`
	Dropped   int64    `json:"dropped"`
}

type alertTarget struct {
	url     string
	events  map[string]bool
	evList  []string
	timeout time.Duration
	headers map[string]string
}

type alertDispatcher struct {
	mu      sync.RWMutex
	target  *alertTarget
	closed  bool
	queue   chan alertEvent
	wg      sync.WaitGroup
	sent    atomic.Int64
	failed  atomic.Int64
	dropped atomic.Int64
	client  *http.Client
}

func newAlertDispatcher() *alertDispatcher {
	return &alertDispatcher{
		client: &http.Client{},
	}
}

func (d *alertDispatcher) configure(cfg alertsConfig) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	if cfg.WebhookURL == "" {
		d.target = nil
		d.mu.Unlock()
		return
	}
	timeout := defaultAlertTimeout
	if cfg.TimeoutMS > 0 {
		timeout = time.Duration(cfg.TimeoutMS) * time.Millisecond
	}
	evMap := make(map[string]bool, len(cfg.Events))
	for _, ev := range cfg.Events {
		evMap[ev] = true
	}
	d.target = &alertTarget{
		url:     cfg.WebhookURL,
		events:  evMap,
		evList:  append([]string(nil), cfg.Events...),
		timeout: timeout,
		headers: maps.Clone(cfg.Headers),
	}
	if d.queue == nil {
		d.queue = make(chan alertEvent, alertQueueCap)
		d.wg.Add(1)
		go d.run(d.queue)
	}
	d.mu.Unlock()
}

func (d *alertDispatcher) emit(ev alertEvent) {
	if d == nil {
		return
	}
	d.mu.RLock()
	if d.closed || d.target == nil || !d.target.events[ev.Event] || d.queue == nil {
		d.mu.RUnlock()
		return
	}
	q := d.queue
	ev.Plugin = pluginName
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	select {
	case q <- ev:
	default:
		d.dropped.Add(1)
	}
	d.mu.RUnlock()
}

func (d *alertDispatcher) run(q <-chan alertEvent) {
	defer d.wg.Done()
	for ev := range q {
		d.mu.RLock()
		target := d.target
		d.mu.RUnlock()
		if target == nil {
			continue
		}
		if d.send(target, ev) {
			d.sent.Add(1)
		} else {
			d.failed.Add(1)
		}
	}
}

func (d *alertDispatcher) send(target *alertTarget, ev alertEvent) bool {
	payload, err := json.Marshal(ev)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), target.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.url, bytes.NewReader(payload))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range target.headers {
		req.Header.Set(k, v)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		pluginLog(context.Background(), logLevelWarn, "veil webhook alert failed: "+err.Error(), map[string]any{"event": ev.Event})
		return false
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		pluginLog(context.Background(), logLevelWarn, "veil webhook alert returned non-2xx status", map[string]any{"event": ev.Event, "status": resp.StatusCode})
		return false
	}
	return true
}

func (d *alertDispatcher) status() alertStatus {
	if d == nil {
		return alertStatus{}
	}
	d.mu.RLock()
	t := d.target
	d.mu.RUnlock()
	st := alertStatus{
		Sent:    d.sent.Load(),
		Failed:  d.failed.Load(),
		Dropped: d.dropped.Load(),
	}
	if t != nil {
		st.Enabled = true
		st.Events = append([]string(nil), t.evList...)
		st.TimeoutMS = int(t.timeout / time.Millisecond)
	}
	return st
}

func (d *alertDispatcher) close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	q := d.queue
	d.queue = nil
	d.mu.Unlock()
	if q != nil {
		close(q)
		d.wg.Wait()
	}
}
