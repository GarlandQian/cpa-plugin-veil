package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestModelsFormatsGlobsAndAliases(t *testing.T) {
	p, err := buildPlugin(t, []byte(`
models: ["gpt-*", "claude-sonnet-*"]
skip_models: ["gpt-4o-mini*"]
formats: ["anthropic", "chat_completions"]
skip_formats: ["responses"]
`), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Matches models + format alias anthropic -> claude
	masked := intercept(t, p, abiRequestInterceptRequest{
		Model:        "claude-sonnet-4",
		SourceFormat: "claude",
		Body:         []byte(`{"input":"mail alice@acme-corp.cn"}`),
	})
	if !emailPlaceholder.Match(masked) {
		t.Fatalf("expected masking for claude-sonnet-4/claude: %s", masked)
	}
	// Skipped by skip_models glob
	if got := intercept(t, p, abiRequestInterceptRequest{
		Model:        "gpt-4o-mini-2025",
		SourceFormat: "openai",
		Body:         []byte(`{"input":"mail alice@acme-corp.cn"}`),
	}); got != nil {
		t.Fatalf("expected skip_models glob to skip: %s", got)
	}
	// Skipped by models allowlist
	if got := intercept(t, p, abiRequestInterceptRequest{
		Model:        "gemini-2.5",
		SourceFormat: "openai",
		Body:         []byte(`{"input":"mail alice@acme-corp.cn"}`),
	}); got != nil {
		t.Fatalf("expected models allowlist to skip: %s", got)
	}
	// Skipped by formats allowlist
	if got := intercept(t, p, abiRequestInterceptRequest{
		Model:        "gpt-4o",
		SourceFormat: "openai-response",
		Body:         []byte(`{"input":"mail alice@acme-corp.cn"}`),
	}); got != nil {
		t.Fatalf("expected formats allowlist to skip: %s", got)
	}
}

func TestTieredPoliciesOverlayAndValidation(t *testing.T) {
	p, err := buildPlugin(t, []byte(`
actions:
  EMAIL: block
policies:
  - name: relax-claude
    models: ["claude-*"]
    formats: ["anthropic"]
    categories:
      ip: true
    actions:
      EMAIL: mask
    terms: ["ProjectX"]
    allow: ["ops@acme-corp.cn"]
`), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Base policy blocks EMAIL on openai/gpt-4o.
	resp := hostOf(t, p).requestHook("request.intercept_before", abiRequestInterceptRequest{
		Model:        "gpt-4o",
		SourceFormat: "openai",
		Body:         []byte(`{"input":"mail alice@acme-corp.cn"}`),
	})
	if !resp.Terminate {
		t.Fatalf("expected base policy to block EMAIL: %+v", resp)
	}
	// relax-claude cancels block -> mask, enables ip, adds term and allow.
	got := string(intercept(t, p, abiRequestInterceptRequest{
		Model:        "claude-sonnet-4",
		SourceFormat: "claude",
		Body:         []byte(`{"input":"alice@acme-corp.cn ops@acme-corp.cn ProjectX 47.100.12.34"}`),
	}))
	for _, want := range []string{"{{EMAIL_", "ops@acme-corp.cn", "{{TERM_", "public-ip-"} {
		if !strings.Contains(got, want) {
			t.Errorf("policy overlay missing %q in %s", want, got)
		}
	}
	// Invalid policy must fail configuration.
	if _, err := buildPlugin(t, []byte("policies:\n  - categories: {bogus: true}\n"), t.TempDir()); err == nil {
		t.Fatal("expected invalid policy category to fail")
	}
}

func TestStatusMetricsAndJSONPreview(t *testing.T) {
	const secretKey = "1122334455667788990011223344556677889900112233445566778899001122"
	p, err := buildPlugin(t, []byte(`
key: "`+secretKey+`"
alerts:
  webhook_url: "https://example.invalid/hook"
  events: [block]
  headers:
    Authorization: "Bearer super-secret-webhook-token"
`), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p.schemaVersion = 16
	p.abiVersion = 2

	h := hostOf(t, p)
	r := h.send("k1", `{"model":"gpt-4o","input":"mail alice@acme-corp.cn"}`)
	ph := emailPlaceholder.FindString(string(r.upstream))
	_ = h.respond(r, `{"output":"reply `+ph+`"}`)

	statusResp := p.handleManagement(pluginapi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/veil/status",
	})
	rawStatus := string(statusResp.Body)
	if statusResp.StatusCode != http.StatusOK || statusResp.Headers.Get("X-Veil-Raw-JSON") != "1" {
		t.Fatalf("status = %d headers=%v body=%s", statusResp.StatusCode, statusResp.Headers, rawStatus)
	}
	for _, secret := range []string{secretKey, "super-secret-webhook-token", "alice@acme-corp.cn"} {
		if strings.Contains(rawStatus, secret) {
			t.Fatalf("/status leaked %q: %s", secret, rawStatus)
		}
	}
	var stObj map[string]any
	if err := json.Unmarshal(statusResp.Body, &stObj); err != nil {
		t.Fatal(err)
	}
	pers := stObj["persistence"].(map[string]any)
	pol := stObj["policy"].(map[string]any)
	if pers["vault_limit"].(float64) <= 0 || pol["rules_loaded"].(float64) <= 0 {
		t.Fatalf("missing vault_limit or rules_loaded in /status: %s", rawStatus)
	}

	// Verify ?new=1, ?unrestored=1 filters and summary new_requests/unrestored_requests counters.
	p.records.Flush()
	// Add a second request with an unknown placeholder in response to trigger unrestored.
	r2 := h.send("k1", `{"model":"gpt-4o","input":"mail alice@acme-corp.cn"}`)
	_ = h.respond(r2, `{"output":"stale {{EMAIL_aaaaaaaa}}"}`)
	p.records.Flush()
	_, sumObj, rawSum := manage(t, p, http.MethodGet, "/v0/management/plugins/veil/summary", url.Values{"days": {"7"}}, "")
	if sumObj["new_requests"] != float64(1) || sumObj["unrestored_requests"] != float64(1) {
		t.Fatalf("summary new/unrestored mismatch: %s", rawSum)
	}
	_, newList, rawNew := manage(t, p, http.MethodGet, "/v0/management/plugins/veil/records", url.Values{"new": {"1"}}, "")
	if len(newList["records"].([]any)) != 1 {
		t.Fatalf("?new=1 records = %s", rawNew)
	}
	_, unList, rawUn := manage(t, p, http.MethodGet, "/v0/management/plugins/veil/records", url.Values{"unrestored": {"1"}}, "")
	if len(unList["records"].([]any)) != 1 {
		t.Fatalf("?unrestored=1 records = %s", rawUn)
	}

	metricsResp := p.handleManagement(pluginapi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/veil/metrics",
	})
	metrics := string(metricsResp.Body)
	if metricsResp.StatusCode != http.StatusOK || !strings.HasPrefix(metricsResp.Headers.Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("metrics = %d headers=%v", metricsResp.StatusCode, metricsResp.Headers)
	}
	for _, want := range []string{
		`veil_info{version="`,
		`veil_requests_total{outcome="masked"} 2`,
		`veil_placeholders_restored_total 1`,
		`veil_placeholders_unresolved_total 1`,
		`veil_hits_total{kind="EMAIL"} 2`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q:\n%s", want, metrics)
		}
	}

	// JSON preview exercises real fields traversal (keeps model/signature, masks tool_use.input and secret-field).
	payload := `{"model":"gpt-4o","messages":[{"role":"user","content":"mail test@acme-corp.cn"},{"role":"assistant","content":[{"type":"thinking","thinking":"keep@acme-corp.cn","signature":"sig123"},{"type":"tool_use","name":"call","input":{"api_key":"custom-value-123456","ip":"47.100.12.34"}}]}]}`
	reqBody, _ := json.Marshal(map[string]any{
		"text": payload,
		"mode": "json",
		"override": map[string]any{
			"categories": map[string]bool{"ip": true},
			"actions":    map[string]string{"EMAIL": "block"},
		},
	})
	status, out, raw := manage(t, p, http.MethodPost, "/v0/management/plugins/veil/preview", url.Values{}, string(reqBody))
	if status != http.StatusOK || out["mode"] != "json" || out["blocked"] != true {
		t.Fatalf("json preview = %d %s", status, raw)
	}
	masked := out["text"].(string)
	if !strings.Contains(masked, "keep@acme-corp.cn") || !strings.Contains(masked, "sig123") {
		t.Fatalf("json preview touched sealed thinking block: %s", masked)
	}
	if strings.Contains(masked, "custom-value-123456") || strings.Contains(masked, "47.100.12.34") {
		t.Fatalf("json preview missed secret-field or overridden ip: %s", masked)
	}
	if status, _, _ := manage(t, p, http.MethodPost, "/v0/management/plugins/veil/preview", nil, `{"mode":"json","text":"not json"}`); status != http.StatusBadRequest {
		t.Fatalf("invalid json preview status = %d", status)
	}
}

func TestWebhookAlertsAreAsyncAndZeroPlaintext(t *testing.T) {
	var mu sync.Mutex
	var gotAuth string
	var gotBody string
	done := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotBody = string(b)
		mu.Unlock()
		select {
		case done <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	p, err := buildPlugin(t, []byte(`
actions:
  EMAIL: block
alerts:
  webhook_url: "`+srv.URL+`"
  events: [block]
  headers:
    Authorization: "Bearer hook-token"
`), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	resp := hostOf(t, p).requestHook("request.intercept_before", abiRequestInterceptRequest{
		RequestID: "req-alert-1",
		Model:     "gpt-4o",
		Body:      []byte(`{"input":"secret-mail@acme-corp.cn"}`),
	})
	if !resp.Terminate {
		t.Fatalf("expected block: %+v", resp)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for webhook alert")
	}
	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer hook-token" {
		t.Fatalf("webhook auth = %q", gotAuth)
	}
	if !strings.Contains(gotBody, `"event":"block"`) || !strings.Contains(gotBody, `"EMAIL":1`) {
		t.Fatalf("unexpected alert payload: %s", gotBody)
	}
	if strings.Contains(gotBody, "secret-mail@acme-corp.cn") {
		t.Fatalf("alert payload leaked plaintext: %s", gotBody)
	}
}
