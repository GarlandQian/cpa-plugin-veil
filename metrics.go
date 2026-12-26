package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const latencyRingSize = 256

type latencySummary struct {
	AvgMS  float64 `json:"avg_ms"`
	P95MS  float64 `json:"p95_ms"`
	MaxMS  float64 `json:"max_ms"`
	LastMS float64 `json:"last_ms"`
}

type latencyRing struct {
	mu      sync.Mutex
	samples [latencyRingSize]float64
	count   int
	idx     int
	max     float64
	last    float64
	sum     float64
	total   int64
}

func (l *latencyRing) record(d time.Duration) {
	ms := float64(d.Microseconds()) / 1000.0
	l.mu.Lock()
	l.samples[l.idx] = ms
	l.idx = (l.idx + 1) % latencyRingSize
	if l.count < latencyRingSize {
		l.count++
	}
	l.last = ms
	l.sum += ms
	l.total++
	if ms > l.max {
		l.max = ms
	}
	l.mu.Unlock()
}

func (l *latencyRing) snapshot() latencySummary {
	l.mu.Lock()
	count := l.count
	total := l.total
	sum := l.sum
	maxVal := l.max
	lastVal := l.last
	var cp [latencyRingSize]float64
	copy(cp[:count], l.samples[:count])
	l.mu.Unlock()
	if total == 0 || count == 0 {
		return latencySummary{}
	}
	slice := cp[:count]
	sort.Float64s(slice)
	p95Idx := int(math.Ceil(float64(count)*0.95)) - 1
	if p95Idx < 0 {
		p95Idx = 0
	}
	if p95Idx >= count {
		p95Idx = count - 1
	}
	return latencySummary{
		AvgMS:  roundMS(sum / float64(total)),
		P95MS:  roundMS(slice[p95Idx]),
		MaxMS:  roundMS(maxVal),
		LastMS: roundMS(lastVal),
	}
}

func roundMS(v float64) float64 {
	return math.Round(v*100) / 100
}

type telemetry struct {
	requestsTotal          atomic.Int64
	requestsMasked         atomic.Int64
	requestsWarned         atomic.Int64
	requestsBlocked        atomic.Int64
	requestsError          atomic.Int64
	requestsSkipped        atomic.Int64
	responsesTotal         atomic.Int64
	responsesRestored      atomic.Int64
	responsesBinarySkipped atomic.Int64
	streamsTotal           atomic.Int64
	streamsRestored        atomic.Int64
	placeholdersRestored   atomic.Int64
	placeholdersUnresolved atomic.Int64
	bytesMaskedIn          atomic.Int64
	bytesRestoredOut       atomic.Int64

	maskLatency    latencyRing
	restoreLatency latencyRing

	startedAt          time.Time
	lastReconfiguredAt atomic.Int64
	lastActivityAt     atomic.Int64

	mu           sync.Mutex
	hitsByKind   map[string]int64
	hitsByAction map[string]int64
}

func newTelemetry() *telemetry {
	return &telemetry{
		startedAt:    time.Now().UTC(),
		hitsByKind:   map[string]int64{},
		hitsByAction: map[string]int64{},
	}
}

func (t *telemetry) touchActivity() {
	t.lastActivityAt.Store(time.Now().UTC().UnixNano())
}

func (t *telemetry) recordHits(action string, counts map[string]int) {
	if len(counts) == 0 {
		return
	}
	var sum int64
	t.mu.Lock()
	for k, n := range counts {
		t.hitsByKind[k] += int64(n)
		sum += int64(n)
	}
	t.hitsByAction[action] += sum
	t.mu.Unlock()
}

func (t *telemetry) recordSettle(back, unrestored map[string]int, isStream bool) {
	var bSum, uSum int64
	for _, n := range back {
		bSum += int64(n)
	}
	for _, n := range unrestored {
		uSum += int64(n)
	}
	if bSum > 0 {
		t.placeholdersRestored.Add(bSum)
		if isStream {
			t.streamsRestored.Add(1)
		} else {
			t.responsesRestored.Add(1)
		}
	}
	if uSum > 0 {
		t.placeholdersUnresolved.Add(uSum)
	}
}

type telemetrySnapshot struct {
	RequestsTotal          int64            `json:"requests_total"`
	RequestsMasked         int64            `json:"requests_masked"`
	RequestsWarned         int64            `json:"requests_warned"`
	RequestsBlocked        int64            `json:"requests_blocked"`
	RequestsError          int64            `json:"requests_error"`
	RequestsSkipped        int64            `json:"requests_skipped"`
	ResponsesTotal         int64            `json:"responses_total"`
	ResponsesRestored      int64            `json:"responses_restored"`
	ResponsesBinarySkipped int64            `json:"responses_binary_skipped"`
	StreamsTotal           int64            `json:"streams_total"`
	StreamsRestored        int64            `json:"streams_restored"`
	PlaceholdersRestored   int64            `json:"placeholders_restored"`
	PlaceholdersUnresolved int64            `json:"placeholders_unresolved"`
	BytesMaskedIn          int64            `json:"bytes_masked_in"`
	BytesRestoredOut       int64            `json:"bytes_restored_out"`
	MaskLatency            latencySummary   `json:"mask_latency_ms"`
	RestoreLatency         latencySummary   `json:"restore_latency_ms"`
	HitsByKind             map[string]int64 `json:"hits_by_kind,omitempty"`
	HitsByAction           map[string]int64 `json:"hits_by_action,omitempty"`
}

func (t *telemetry) snapshot() telemetrySnapshot {
	if t == nil {
		return telemetrySnapshot{}
	}
	t.mu.Lock()
	byKind := make(map[string]int64, len(t.hitsByKind))
	for k, v := range t.hitsByKind {
		byKind[k] = v
	}
	byAction := make(map[string]int64, len(t.hitsByAction))
	for k, v := range t.hitsByAction {
		byAction[k] = v
	}
	t.mu.Unlock()
	return telemetrySnapshot{
		RequestsTotal:          t.requestsTotal.Load(),
		RequestsMasked:         t.requestsMasked.Load(),
		RequestsWarned:         t.requestsWarned.Load(),
		RequestsBlocked:        t.requestsBlocked.Load(),
		RequestsError:          t.requestsError.Load(),
		RequestsSkipped:        t.requestsSkipped.Load(),
		ResponsesTotal:         t.responsesTotal.Load(),
		ResponsesRestored:      t.responsesRestored.Load(),
		ResponsesBinarySkipped: t.responsesBinarySkipped.Load(),
		StreamsTotal:           t.streamsTotal.Load(),
		StreamsRestored:        t.streamsRestored.Load(),
		PlaceholdersRestored:   t.placeholdersRestored.Load(),
		PlaceholdersUnresolved: t.placeholdersUnresolved.Load(),
		BytesMaskedIn:          t.bytesMaskedIn.Load(),
		BytesRestoredOut:       t.bytesRestoredOut.Load(),
		MaskLatency:            t.maskLatency.snapshot(),
		RestoreLatency:         t.restoreLatency.snapshot(),
		HitsByKind:             byKind,
		HitsByAction:           byAction,
	}
}

func promEscapeLabel(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

func sortedKeys(m map[string]int64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (p *veilPlugin) renderPrometheusMetrics() string {
	var b strings.Builder
	s := p.telemetry.snapshot()
	var uptime int64
	if p.telemetry != nil {
		uptime = max(0, int64(time.Since(p.telemetry.startedAt).Seconds()))
	}
	var vaultLen, sentLen int
	if p.vault != nil {
		vaultLen = p.vault.Len()
	}
	if p.masker != nil {
		sentLen = p.masker.SentCount()
	}
	var dropped int64
	if p.records != nil {
		dropped = p.records.Dropped()
	}
	var alerts alertStatus
	if p.alerts != nil {
		alerts = p.alerts.status()
	}
	abiVer := p.abiVersion
	if abiVer == 0 {
		abiVer = 1
	}

	fmt.Fprintf(&b, "# HELP veil_info Build and protocol information for Veil.\n# TYPE veil_info gauge\n")
	fmt.Fprintf(&b, "veil_info{version=\"%s\",abi=\"%d\",schema=\"%d\"} 1\n", promEscapeLabel(pluginVersion), abiVer, p.schemaVersion)
	fmt.Fprintf(&b, "# HELP veil_uptime_seconds Seconds since this Veil instance initialized.\n# TYPE veil_uptime_seconds gauge\nveil_uptime_seconds %d\n", uptime)

	fmt.Fprintf(&b, "# HELP veil_requests_total Request passes handled by outcome.\n# TYPE veil_requests_total counter\n")
	fmt.Fprintf(&b, "veil_requests_total{outcome=\"total\"} %d\n", s.RequestsTotal)
	fmt.Fprintf(&b, "veil_requests_total{outcome=\"masked\"} %d\n", s.RequestsMasked)
	fmt.Fprintf(&b, "veil_requests_total{outcome=\"warned\"} %d\n", s.RequestsWarned)
	fmt.Fprintf(&b, "veil_requests_total{outcome=\"blocked\"} %d\n", s.RequestsBlocked)
	fmt.Fprintf(&b, "veil_requests_total{outcome=\"error\"} %d\n", s.RequestsError)
	fmt.Fprintf(&b, "veil_requests_total{outcome=\"skipped\"} %d\n", s.RequestsSkipped)

	fmt.Fprintf(&b, "# HELP veil_responses_total Non-streaming responses handled.\n# TYPE veil_responses_total counter\n")
	fmt.Fprintf(&b, "veil_responses_total{outcome=\"total\"} %d\n", s.ResponsesTotal)
	fmt.Fprintf(&b, "veil_responses_total{outcome=\"restored\"} %d\n", s.ResponsesRestored)
	fmt.Fprintf(&b, "veil_responses_total{outcome=\"binary_skipped\"} %d\n", s.ResponsesBinarySkipped)

	fmt.Fprintf(&b, "# HELP veil_streams_total Streaming responses handled.\n# TYPE veil_streams_total counter\n")
	fmt.Fprintf(&b, "veil_streams_total{outcome=\"total\"} %d\n", s.StreamsTotal)
	fmt.Fprintf(&b, "veil_streams_total{outcome=\"restored\"} %d\n", s.StreamsRestored)

	if len(s.HitsByKind) > 0 {
		fmt.Fprintf(&b, "# HELP veil_hits_total Sensitive value occurrences found by kind.\n# TYPE veil_hits_total counter\n")
		for _, k := range sortedKeys(s.HitsByKind) {
			fmt.Fprintf(&b, "veil_hits_total{kind=\"%s\"} %d\n", promEscapeLabel(k), s.HitsByKind[k])
		}
	}
	if len(s.HitsByAction) > 0 {
		fmt.Fprintf(&b, "# HELP veil_hits_by_action_total Sensitive value occurrences found by action.\n# TYPE veil_hits_by_action_total counter\n")
		for _, k := range sortedKeys(s.HitsByAction) {
			fmt.Fprintf(&b, "veil_hits_by_action_total{action=\"%s\"} %d\n", promEscapeLabel(k), s.HitsByAction[k])
		}
	}

	fmt.Fprintf(&b, "# HELP veil_placeholders_restored_total Placeholders and stand-ins restored in responses.\n# TYPE veil_placeholders_restored_total counter\nveil_placeholders_restored_total %d\n", s.PlaceholdersRestored)
	fmt.Fprintf(&b, "# HELP veil_placeholders_unresolved_total Placeholders that could not be restored.\n# TYPE veil_placeholders_unresolved_total counter\nveil_placeholders_unresolved_total %d\n", s.PlaceholdersUnresolved)

	fmt.Fprintf(&b, "# HELP veil_bytes_total Request and response bytes processed.\n# TYPE veil_bytes_total counter\n")
	fmt.Fprintf(&b, "veil_bytes_total{direction=\"in\"} %d\n", s.BytesMaskedIn)
	fmt.Fprintf(&b, "veil_bytes_total{direction=\"out\"} %d\n", s.BytesRestoredOut)

	fmt.Fprintf(&b, "# HELP veil_vault_entries Current mappings held in Vault.\n# TYPE veil_vault_entries gauge\nveil_vault_entries %d\n", vaultLen)
	fmt.Fprintf(&b, "# HELP veil_sent_entries Current hashed Sent forms held in memory.\n# TYPE veil_sent_entries gauge\nveil_sent_entries %d\n", sentLen)
	fmt.Fprintf(&b, "# HELP veil_records_dropped_total Masking records dropped due to full queue.\n# TYPE veil_records_dropped_total counter\nveil_records_dropped_total %d\n", dropped)

	writeLatency := func(metric, help string, l latencySummary) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", metric, help, metric)
		fmt.Fprintf(&b, "%s{stat=\"avg\"} %.2f\n", metric, l.AvgMS)
		fmt.Fprintf(&b, "%s{stat=\"p95\"} %.2f\n", metric, l.P95MS)
		fmt.Fprintf(&b, "%s{stat=\"max\"} %.2f\n", metric, l.MaxMS)
		fmt.Fprintf(&b, "%s{stat=\"last\"} %.2f\n", metric, l.LastMS)
	}
	writeLatency("veil_mask_latency_ms", "Request masking duration in milliseconds.", s.MaskLatency)
	writeLatency("veil_restore_latency_ms", "Response restoration duration in milliseconds.", s.RestoreLatency)

	fmt.Fprintf(&b, "# HELP veil_alerts_total Async webhook alert delivery outcomes.\n# TYPE veil_alerts_total counter\n")
	fmt.Fprintf(&b, "veil_alerts_total{outcome=\"sent\"} %d\n", alerts.Sent)
	fmt.Fprintf(&b, "veil_alerts_total{outcome=\"failed\"} %d\n", alerts.Failed)
	fmt.Fprintf(&b, "veil_alerts_total{outcome=\"dropped\"} %d\n", alerts.Dropped)

	return b.String()
}
