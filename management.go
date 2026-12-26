package main

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/GarlandQian/cpa-plugin-veil/internal/detect"
	"github.com/GarlandQian/cpa-plugin-veil/internal/mask"
	"github.com/GarlandQian/cpa-plugin-veil/internal/records"
	"github.com/GarlandQian/cpa-plugin-veil/internal/vault"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// recordsPage is the Masking records page. CPA serves plugin resources to
// anyone, so it holds no data: it reads the records from the Management API
// with the management key (ADR-0005).
//
//go:embed web/records.html
var recordsPage []byte

const (
	managementPrefix = "/v0/management/plugins/"
	resourcePrefix   = "/v0/resource/plugins/"
	// recordsMenu is the page's entry in the management panel's menu.
	recordsMenu = "脱敏记录"
	// previewMax is the most text a preview masks.
	previewMax = 64 << 10
	// listMax is the most records one page of the list holds.
	listMax = 200
)

type abiManagementRoute struct {
	Method      string `json:"Method,omitempty"`
	Path        string `json:"Path"`
	Menu        string `json:"Menu,omitempty"`
	Description string `json:"Description,omitempty"`
}

type abiManagementRegistration struct {
	Routes    []abiManagementRoute `json:"routes"`
	Resources []abiManagementRoute `json:"resources"`
}

type abiManagementRequest struct {
	pluginapi.ManagementRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// managementRoutes are the records page and the Management API it reads.
// The routes go under the plugin's ID, which is its file's name and which
// the host gives as the end of resourceBase.
func managementRoutes(resourceBase string) abiManagementRegistration {
	id := strings.TrimPrefix(strings.TrimRight(resourceBase, "/"), strings.TrimRight(resourcePrefix, "/")+"/")
	if id == "" || strings.Contains(id, "/") {
		id = pluginName
	}
	base := managementPrefix + id
	return abiManagementRegistration{
		Routes: []abiManagementRoute{
			{Method: http.MethodGet, Path: base + "/summary"},
			{Method: http.MethodGet, Path: base + "/records"},
			{Method: http.MethodGet, Path: base + "/record"},
			{Method: http.MethodGet, Path: base + "/record-values"},
			{Method: http.MethodPost, Path: base + "/clear"},
			{Method: http.MethodPost, Path: base + "/preview"},
			{Method: http.MethodGet, Path: base + "/status"},
			{Method: http.MethodGet, Path: base + "/metrics"},
		},
		Resources: []abiManagementRoute{{
			Path:        "/index.html",
			Menu:        recordsMenu,
			Description: "Masking records of Veil, with original values available on demand while still in memory.",
		}},
	}
}

// handleManagement answers the records page and its authenticated Management
// API. Only record-values reads originals from the Vault (ADR-0005).
func (p *veilPlugin) handleManagement(req pluginapi.ManagementRequest) pluginapi.ManagementResponse {
	path := strings.TrimRight(req.Path, "/")
	if strings.HasPrefix(path, resourcePrefix) {
		if req.Method == http.MethodGet && strings.HasSuffix(path, "/index.html") {
			return pluginapi.ManagementResponse{
				StatusCode: http.StatusOK,
				Headers: http.Header{
					"Content-Type":           {"text/html; charset=utf-8"},
					"Cache-Control":          {"no-store"},
					"X-Content-Type-Options": {"nosniff"},
				},
				Body: recordsPage,
			}
		}
		return jsonResponse(http.StatusNotFound, map[string]string{"error": "not found"})
	}
	if !strings.HasPrefix(path, managementPrefix) {
		return jsonResponse(http.StatusNotFound, map[string]string{"error": "not found"})
	}
	name := path[strings.LastIndexByte(path, '/')+1:]
	switch req.Method + " " + name {
	case "GET summary":
		return p.withRawHeader(p.summary(req))
	case "GET records":
		return p.withRawHeader(p.list(req))
	case "GET record":
		return p.withRawHeader(p.recordDetail(req))
	case "GET record-values":
		return p.withRawHeader(p.recordValues(req))
	case "POST clear":
		return p.withRawHeader(p.clearRecords())
	case "POST preview":
		return p.withRawHeader(p.preview(req))
	case "GET status":
		return p.withRawHeader(p.statusHandler())
	case "GET metrics":
		return p.metricsHandler()
	}
	return p.withRawHeader(jsonResponse(http.StatusNotFound, map[string]string{"error": "not found"}))
}

func (p *veilPlugin) withRawHeader(resp pluginapi.ManagementResponse) pluginapi.ManagementResponse {
	if p != nil && p.schemaVersion >= pluginabi.SchemaVersionRawManagementResponse {
		if resp.Headers == nil {
			resp.Headers = http.Header{}
		}
		resp.Headers.Set("X-Veil-Raw-JSON", "1")
	}
	return resp
}

func (p *veilPlugin) summary(req pluginapi.ManagementRequest) pluginapi.ManagementResponse {
	if p.records == nil {
		return jsonResponse(http.StatusOK, map[string]bool{"enabled": false})
	}
	days := 7
	if v := req.Query.Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 30 {
			return badRequest("days must be a number from 1 to 30")
		}
		days = n
	}
	return jsonResponse(http.StatusOK, struct {
		Enabled bool `json:"enabled"`
		records.Summary
	}{true, p.records.Summary(days)})
}

func (p *veilPlugin) list(req pluginapi.ManagementRequest) pluginapi.ManagementResponse {
	if p.records == nil {
		return jsonResponse(http.StatusOK, map[string]any{"enabled": false, "records": []records.Record{}, "more": false})
	}
	q := req.Query
	var before int64
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return badRequest("before must be a record key")
		}
		before = n
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > listMax {
			return badRequest("limit must be a number from 1 to " + strconv.Itoa(listMax))
		}
		limit = n
	}
	f := records.Filter{
		Model:      q.Get("model"),
		Action:     q.Get("action"),
		Stopped:    q.Get("stopped") == "1",
		OnlyNew:    q.Get("new") == "1",
		Unrestored: q.Get("unrestored") == "1",
	}
	for _, kind := range strings.Split(q.Get("kind"), ",") {
		if kind = strings.TrimSpace(kind); kind != "" {
			f.Kinds = append(f.Kinds, kind)
		}
	}
	if q.Has("caller") {
		caller := q.Get("caller")
		f.Caller = &caller
	}
	list, more := p.records.List(before, limit, f)
	out := make([]listed, len(list))
	for i, r := range list {
		out[i] = listed{Record: r, Glimpse: glimpse(r)}
		out[i].Snips = nil // a record's own page shows them
	}
	return jsonResponse(http.StatusOK, map[string]any{"enabled": true, "records": out, "more": more})
}

// listed is a record as the list tells it: without its Snips, with a
// Glimpse of one.
type listed struct {
	records.Record
	// Glimpse is the Snip of the record's first value that has one, for the
	// list to show what the request was about.
	Glimpse string `json:"glimpse,omitempty"`
}

func glimpse(r records.Record) string {
	for _, v := range r.Values {
		if s := r.Snips[v.Placeholder]; s != "" {
			return s
		}
	}
	return ""
}

func (p *veilPlugin) recordDetail(req pluginapi.ManagementRequest) pluginapi.ManagementResponse {
	if p.records == nil {
		return jsonResponse(http.StatusNotFound, map[string]string{"error": "records are off"})
	}
	key, err := strconv.ParseInt(req.Query.Get("key"), 10, 64)
	if err != nil {
		return badRequest("key must be a record key")
	}
	r, ok := p.records.Get(key)
	if !ok {
		return jsonResponse(http.StatusNotFound, map[string]string{"error": "no such record"})
	}
	return jsonResponse(http.StatusOK, r)
}

// recordValues reveals only the values of an existing record, in its own
// Caller scope. A warn or stopped value was only Peeked, not retained: its
// candidate must not accidentally resolve to another value in the Vault.
func (p *veilPlugin) recordValues(req pluginapi.ManagementRequest) pluginapi.ManagementResponse {
	if p.records == nil {
		return jsonResponse(http.StatusNotFound, map[string]string{"error": "records are off"})
	}
	key, err := strconv.ParseInt(req.Query.Get("key"), 10, 64)
	if err != nil || key <= 0 {
		return badRequest("key must be a record key")
	}
	r, ok := p.records.Get(key)
	if !ok {
		return jsonResponse(http.StatusNotFound, map[string]string{"error": "no such record"})
	}
	values := make(map[string]string)
	if p.vault != nil && r.Stopped == "" {
		for _, v := range r.Values {
			if v.Action != "mask" {
				continue
			}
			if value, ok := p.vault.Lookup(r.Caller, v.Placeholder); ok {
				values[v.Placeholder] = value
			}
		}
	}
	return jsonResponse(http.StatusOK, map[string]any{"values": values})
}

func (p *veilPlugin) clearRecords() pluginapi.ManagementResponse {
	if p.records == nil {
		return jsonResponse(http.StatusOK, map[string]bool{"cleared": false})
	}
	if err := p.records.Clear(); err != nil {
		return jsonResponse(http.StatusInternalServerError, map[string]string{"error": "some records could not be deleted from disk"})
	}
	return jsonResponse(http.StatusOK, map[string]bool{"cleared": true})
}

// previewHit is one value a preview found, told as a record tells it.
type previewHit struct {
	Placeholder string   `json:"p"`
	Kind        string   `json:"kind"`
	Rule        string   `json:"rule,omitempty"`
	Head        string   `json:"head,omitempty"`
	Len         int      `json:"len"`
	N           int      `json:"n"`
	Action      string   `json:"action"`
	Paths       []string `json:"paths,omitempty"`
}

func (p *veilPlugin) preview(req pluginapi.ManagementRequest) pluginapi.ManagementResponse {
	var in struct {
		Text     string           `json:"text"`
		Mode     string           `json:"mode,omitempty"`
		Model    string           `json:"model,omitempty"`
		Format   string           `json:"format,omitempty"`
		Override *previewOverride `json:"override,omitempty"`
	}
	if err := json.Unmarshal(req.Body, &in); err != nil {
		return badRequest("the body must be {\"text\": \"...\"}")
	}
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if mode == "" {
		mode = "text"
	}
	if mode != "text" && mode != "json" {
		return badRequest("mode must be text or json")
	}
	truncated := false
	if len(in.Text) > previewMax {
		cut := previewMax
		for cut > 0 && !utf8.RuneStart(in.Text[cut]) {
			cut--
		}
		in.Text, truncated = in.Text[:cut], true
	}
	masker := p.masker
	var matchedPolicies []string
	if p.policies != nil {
		var err error
		masker, matchedPolicies, err = p.policies.resolveOverlay(strings.TrimSpace(in.Model), "", strings.TrimSpace(in.Format), in.Override)
		if err != nil {
			return badRequest("invalid override: " + err.Error())
		}
	}
	start := time.Now()
	var (
		text    string
		values  []mask.Value
		blocked bool
	)
	if mode == "json" {
		var err error
		text, values, blocked, err = masker.PreviewJSON([]byte(in.Text))
		if err != nil {
			return badRequest("text must be a valid JSON object when mode is json")
		}
	} else {
		text, values = masker.Preview(in.Text)
		for _, v := range values {
			if v.Action == mask.Block {
				blocked = true
				break
			}
		}
	}
	hits := make([]previewHit, 0, len(values))
	for _, v := range values {
		hits = append(hits, previewHit{
			Placeholder: v.Placeholder,
			Kind:        v.Kind,
			Rule:        v.Rule,
			Head:        v.Head,
			Len:         v.Len,
			N:           v.N,
			Action:      string(v.Action),
			Paths:       v.Paths,
		})
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"mode":        mode,
		"text":        text,
		"hits":        hits,
		"blocked":     blocked,
		"truncated":   truncated,
		"duration_ms": roundMS(float64(time.Since(start).Microseconds()) / 1000.0),
		"policy":      matchedPolicies,
	})
}

func (p *veilPlugin) metricsHandler() pluginapi.ManagementResponse {
	return pluginapi.ManagementResponse{
		StatusCode: http.StatusOK,
		Headers: http.Header{
			"Content-Type":  {"text/plain; version=0.0.4; charset=utf-8"},
			"Cache-Control": {"no-store"},
		},
		Body: []byte(p.renderPrometheusMetrics()),
	}
}

func (p *veilPlugin) statusHandler() pluginapi.ManagementResponse {
	cats := make(map[string]bool, len(detect.Categories))
	for _, c := range detect.Categories {
		cats[c.ID] = c.On
	}
	for k, v := range p.cfg.Categories {
		cats[k] = v
	}
	actions, _ := p.cfg.actions()
	actionNames := make(map[string]string, len(actions))
	for k, v := range actions {
		actionNames[k] = string(v)
	}
	type policyInfo struct {
		Name        string            `json:"name"`
		Models      []string          `json:"models,omitempty"`
		SkipModels  []string          `json:"skip_models,omitempty"`
		Formats     []string          `json:"formats,omitempty"`
		SkipFormats []string          `json:"skip_formats,omitempty"`
		Categories  map[string]bool   `json:"categories,omitempty"`
		Actions     map[string]string `json:"actions,omitempty"`
		TermsCount  int               `json:"terms_count,omitempty"`
		AllowCount  int               `json:"allow_count,omitempty"`
		Disabled    int               `json:"disabled_rules_count,omitempty"`
	}
	pols := make([]policyInfo, 0, len(p.cfg.Policies))
	for i, pol := range p.cfg.Policies {
		name := pol.Name
		if name == "" {
			name = "policy-" + strconv.Itoa(i+1)
		}
		pols = append(pols, policyInfo{
			Name:        name,
			Models:      pol.Models,
			SkipModels:  pol.SkipModels,
			Formats:     pol.Formats,
			SkipFormats: pol.SkipFormats,
			Categories:  pol.Categories,
			Actions:     pol.Actions,
			TermsCount:  len(pol.Terms),
			AllowCount:  len(pol.Allow),
			Disabled:    len(pol.DisabledRules),
		})
	}
	keySource := "ephemeral"
	if p.cfg.Key != "" {
		keySource = "config"
	} else if p.pluginDir != "" {
		keySource = "file"
	}
	var startedAt, lastReconf, lastActivity string
	var uptime int64
	if p.telemetry != nil {
		startedAt = p.telemetry.startedAt.Format(time.RFC3339)
		uptime = max(0, int64(time.Since(p.telemetry.startedAt).Seconds()))
		if ns := p.telemetry.lastReconfiguredAt.Load(); ns > 0 {
			lastReconf = time.Unix(0, ns).UTC().Format(time.RFC3339)
		}
		if ns := p.telemetry.lastActivityAt.Load(); ns > 0 {
			lastActivity = time.Unix(0, ns).UTC().Format(time.RFC3339)
		}
	}
	var vaultLen, sentLen int
	var sentPersisted bool
	if p.vault != nil {
		vaultLen = p.vault.Len()
	}
	if p.masker != nil {
		sentLen = p.masker.SentCount()
		sentPersisted = p.masker.SentPersisted()
	}
	var recPersisted bool
	var recDropped int64
	if p.records != nil {
		recPersisted = p.records.Persisted()
		recDropped = p.records.Dropped()
	}
	abiVer := p.abiVersion
	if abiVer == 0 {
		abiVer = 1
	}
	var alerts alertStatus
	if p.alerts != nil {
		alerts = p.alerts.status()
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"version":              pluginVersion,
		"abi_version":          abiVer,
		"schema_version":       p.schemaVersion,
		"started_at":           startedAt,
		"uptime_seconds":       uptime,
		"last_reconfigured_at": lastReconf,
		"last_activity_at":     lastActivity,
		"persistence": map[string]any{
			"has_dir":           p.pluginDir != "",
			"key_source":        keySource,
			"sent_persisted":    sentPersisted,
			"sent_entries":      sentLen,
			"vault_entries":     vaultLen,
			"vault_limit":       vault.DefaultLimit,
			"records_enabled":   p.records != nil,
			"records_persisted": recPersisted,
			"records_dropped":   recDropped,
		},
		"policy": map[string]any{
			"models":               p.cfg.Models,
			"skip_models":          p.cfg.SkipModels,
			"formats":              p.cfg.Formats,
			"skip_formats":         p.cfg.SkipFormats,
			"categories":           cats,
			"actions":              actionNames,
			"terms_count":          len(p.cfg.Terms),
			"allow_count":          len(p.cfg.Allow),
			"disabled_rules_count": len(p.cfg.DisabledRules),
			"rules_loaded":         p.rulesLoaded,
			"rules_skipped":        p.rulesSkipped,
			"policies":             pols,
		},
		"telemetry": p.telemetry.snapshot(),
		"alerts":    alerts,
	})
}

func badRequest(message string) pluginapi.ManagementResponse {
	return jsonResponse(http.StatusBadRequest, map[string]string{"error": message})
}

func jsonResponse(status int, v any) pluginapi.ManagementResponse {
	body, err := json.Marshal(v)
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"could not encode the answer"}`)
	}
	return pluginapi.ManagementResponse{
		StatusCode: status,
		Headers:    http.Header{"Content-Type": {"application/json; charset=utf-8"}, "Cache-Control": {"no-store"}},
		Body:       body,
	}
}
