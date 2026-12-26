package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/GarlandQian/cpa-plugin-veil/internal/detect"
	"github.com/GarlandQian/cpa-plugin-veil/internal/mask"

	"gopkg.in/yaml.v3"
)

const pluginName = "veil"

const maxPolicies = 64

type veilConfig struct {
	Key           string            `yaml:"key"`
	BaseDir       string            `yaml:"base_dir"`
	GitleaksTOML  string            `yaml:"gitleaks_toml"`
	RulesTOML     string            `yaml:"rules_toml"`
	DisabledRules []string          `yaml:"disabled_rules"`
	Categories    map[string]bool   `yaml:"categories"`
	Terms         []termConfig      `yaml:"terms"`
	Allow         []string          `yaml:"allow"`
	Models        []string          `yaml:"models"`
	SkipModels    []string          `yaml:"skip_models"`
	Formats       []string          `yaml:"formats"`
	SkipFormats   []string          `yaml:"skip_formats"`
	Actions       map[string]string `yaml:"actions"`
	Policies      []policyConfig    `yaml:"policies"`
	Alerts        alertsConfig      `yaml:"alerts"`
	// Records keeps a Masking record of each request; on unless false.
	Records *bool `yaml:"records"`
}

type policyConfig struct {
	Name          string            `yaml:"name"`
	Models        []string          `yaml:"models"`
	SkipModels    []string          `yaml:"skip_models"`
	Formats       []string          `yaml:"formats"`
	SkipFormats   []string          `yaml:"skip_formats"`
	Categories    map[string]bool   `yaml:"categories"`
	Actions       map[string]string `yaml:"actions"`
	Terms         []termConfig      `yaml:"terms"`
	Allow         []string          `yaml:"allow"`
	DisabledRules []string          `yaml:"disabled_rules"`
}

type alertsConfig struct {
	WebhookURL string            `yaml:"webhook_url"`
	Events     []string          `yaml:"events"`
	TimeoutMS  int               `yaml:"timeout_ms"`
	Headers    map[string]string `yaml:"headers"`
}

// recordsOn says Masking records are kept.
func (cfg *veilConfig) recordsOn() bool {
	return cfg.Records == nil || *cfg.Records
}

// termConfig is a Term, written as the word alone or with its options:
//
//	terms:
//	  - 烛龙
//	  - {term: Phoenix, any_case: true, whole_word: true}
type termConfig struct {
	Term      string `yaml:"term"`
	AnyCase   bool   `yaml:"any_case"`
	WholeWord bool   `yaml:"whole_word"`
}

func (t *termConfig) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		t.Term = node.Value
		return nil
	}
	type plain termConfig
	return node.Decode((*plain)(t))
}

// removedConfigKeys are fields earlier releases accepted that no longer do
// anything. They are reported at startup rather than rejected, so an old
// config keeps loading while the operator is told what to delete.
var removedConfigKeys = []string{"replacement", "replacement_labels"}

func defaultConfig() veilConfig {
	return veilConfig{}
}

// parseConfig decodes the plugin config and lists the removed fields it still
// sets.
func parseConfig(raw []byte) (veilConfig, []string, error) {
	cfg := defaultConfig()
	if len(strings.TrimSpace(string(raw))) == 0 {
		return cfg, nil, nil
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return cfg, nil, fmt.Errorf("invalid veil config: %w", err)
	}
	var fields map[string]yaml.Node
	if err := yaml.Unmarshal(raw, &fields); err != nil {
		return cfg, nil, fmt.Errorf("invalid veil config: %w", err)
	}
	if _, err := cfg.configuredKey(); err != nil {
		return cfg, nil, err
	}
	if _, err := cfg.actions(); err != nil {
		return cfg, nil, fmt.Errorf("invalid veil config: %w", err)
	}
	var removed []string
	for _, key := range removedConfigKeys {
		if _, ok := fields[key]; ok {
			removed = append(removed, key)
		}
	}
	cfg.Models = nonEmptyTrimmed(cfg.Models)
	cfg.SkipModels = nonEmptyTrimmed(cfg.SkipModels)
	cfg.Formats = nonEmptyTrimmed(cfg.Formats)
	cfg.SkipFormats = nonEmptyTrimmed(cfg.SkipFormats)
	if len(cfg.Policies) > maxPolicies {
		return cfg, nil, fmt.Errorf("invalid veil config: at most %d policies are allowed", maxPolicies)
	}
	for i := range cfg.Policies {
		p := &cfg.Policies[i]
		p.Name = strings.TrimSpace(p.Name)
		p.Models = nonEmptyTrimmed(p.Models)
		p.SkipModels = nonEmptyTrimmed(p.SkipModels)
		p.Formats = nonEmptyTrimmed(p.Formats)
		p.SkipFormats = nonEmptyTrimmed(p.SkipFormats)
		if _, err := parseActionsMap(p.Actions); err != nil {
			return cfg, nil, fmt.Errorf("invalid veil config: policies[%d]: %w", i, err)
		}
	}
	if err := cfg.Alerts.normalizeAndValidate(); err != nil {
		return cfg, nil, fmt.Errorf("invalid veil config: %w", err)
	}
	return cfg, removed, nil
}

func (a *alertsConfig) normalizeAndValidate() error {
	a.WebhookURL = strings.TrimSpace(a.WebhookURL)
	if a.TimeoutMS < 0 || a.TimeoutMS > 60000 {
		return fmt.Errorf("alerts.timeout_ms must be between 0 and 60000")
	}
	if a.WebhookURL != "" {
		u, err := url.Parse(a.WebhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return fmt.Errorf("alerts.webhook_url must be a valid http or https URL")
		}
	}
	events := nonEmptyTrimmed(a.Events)
	if len(events) > 0 {
		out := make([]string, 0, len(events))
		seen := make(map[string]bool, len(events))
		for _, ev := range events {
			ev = strings.ToLower(ev)
			switch ev {
			case "block", "warn", "error":
				if !seen[ev] {
					seen[ev] = true
					out = append(out, ev)
				}
			default:
				return fmt.Errorf("alerts.events: %q must be block, warn, or error", ev)
			}
		}
		a.Events = out
	} else if a.WebhookURL != "" {
		a.Events = []string{"block"}
	}
	return nil
}

func nonEmptyTrimmed(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// configuredKey accepts the same encoding as veil.key, so copying an existing
// key into the config preserves Placeholders. Never include its value in errors.
func (cfg *veilConfig) configuredKey() ([]byte, error) {
	if cfg.Key == "" {
		return nil, nil
	}
	key, err := hex.DecodeString(strings.TrimSpace(cfg.Key))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("invalid veil config: key must be 64 hexadecimal characters (32 bytes)")
	}
	return key, nil
}

// actions returns the configured Action of each Kind, keyed by the Kind in
// upper case.
func (cfg *veilConfig) actions() (map[string]mask.Action, error) {
	return parseActionsMap(cfg.Actions)
}

func parseActionsMap(raw map[string]string) (map[string]mask.Action, error) {
	out := make(map[string]mask.Action, len(raw))
	for kind, action := range raw {
		name := strings.ToUpper(strings.TrimSpace(kind))
		if name == "" {
			return nil, fmt.Errorf("actions: empty kind")
		}
		switch a := mask.Action(strings.ToLower(strings.TrimSpace(action))); a {
		case mask.Mask, mask.Block, mask.Warn:
			out[name] = a
		default:
			return nil, fmt.Errorf("actions[%s]: %q is not mask, block or warn", kind, action)
		}
	}
	return out, nil
}

// resolveGitleaksPath resolves the configured gitleaks rule file. The return is
// split into a path (may be empty) and an embedded flag: when the path is empty
// and embedded is true, the caller should load the rules baked into the binary.
func (cfg *veilConfig) resolveGitleaksPath(pluginDir string) (path string, embedded bool, err error) {
	if cfg.GitleaksTOML == "" {
		if pluginDir != "" {
			builtin := filepath.Join(pluginDir, "rules", "gitleaks.toml")
			if _, err := os.Stat(builtin); err == nil {
				return builtin, false, nil
			}
		}
		// No sidecar file: fall back to the rules compiled into the binary.
		return "", true, nil
	}
	path, err = resolveRulePath(pluginDir, cfg.GitleaksTOML, "gitleaks_toml")
	return path, false, err
}

func resolveRulePath(pluginDir, path, field string) (string, error) {
	if filepath.IsAbs(path) {
		return path, nil
	}
	if pluginDir == "" {
		return "", fmt.Errorf("%s is relative but the original plugin directory is unavailable; set base_dir or use an absolute path", field)
	}
	return filepath.Join(pluginDir, path), nil
}

func normalizeFormat(format string) string {
	f := strings.ToLower(strings.TrimSpace(format))
	switch f {
	case "anthropic":
		return "claude"
	case "chat-completions", "chat_completions", "openai-chat", "openai-chat-completions", "openai_chat_completions":
		return "openai"
	case "responses", "openai-responses", "openai_responses":
		return "openai-response"
	case "decisions", "openai_decisions":
		return "openai-decisions"
	case "gemini_cli":
		return "gemini-cli"
	default:
		return f
	}
}

// matchGlob matches a case-insensitive pattern supporting '*' (including '/')
// and '?' wildcards.
func matchGlob(pattern, value string) bool {
	p := strings.ToLower(pattern)
	s := strings.ToLower(value)
	pi, si, starIdx, matchIdx := 0, 0, -1, 0
	for si < len(s) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func matchesAnyModel(patterns []string, model, requestedModel string) bool {
	for _, pat := range patterns {
		if (model != "" && matchGlob(pat, model)) || (requestedModel != "" && matchGlob(pat, requestedModel)) {
			return true
		}
	}
	return false
}

func matchesAnyFormat(formats []string, normFormat string) bool {
	if normFormat == "" {
		return false
	}
	for _, f := range formats {
		if normalizeFormat(f) == normFormat {
			return true
		}
	}
	return false
}

func (cfg *veilConfig) shouldSkip(model, requestedModel, format string) bool {
	nf := normalizeFormat(format)
	if len(cfg.SkipFormats) > 0 && matchesAnyFormat(cfg.SkipFormats, nf) {
		return true
	}
	if len(cfg.Formats) > 0 && !matchesAnyFormat(cfg.Formats, nf) {
		return true
	}
	if len(cfg.SkipModels) > 0 && matchesAnyModel(cfg.SkipModels, model, requestedModel) {
		return true
	}
	if len(cfg.Models) > 0 && !matchesAnyModel(cfg.Models, model, requestedModel) {
		return true
	}
	return false
}

func loadRuleSources(pluginDir string, cfg veilConfig) (rules []byte, extra []byte, source string, err error) {
	tomlPath, embedded, err := cfg.resolveGitleaksPath(pluginDir)
	if err != nil {
		return nil, nil, "", err
	}
	switch {
	case embedded:
		source = "embedded rules"
	case cfg.GitleaksTOML != "":
		source = fmt.Sprintf("gitleaks_toml %q", tomlPath)
	default:
		source = fmt.Sprintf("sidecar rules file %q", tomlPath)
	}
	rules = embeddedGitleaks
	if !embedded {
		raw, err := os.ReadFile(tomlPath)
		if err != nil {
			return nil, nil, "", fmt.Errorf("failed to read %s: %w", source, err)
		}
		rules = raw
	}
	if cfg.RulesTOML != "" {
		path, err := resolveRulePath(pluginDir, cfg.RulesTOML, "rules_toml")
		if err != nil {
			return nil, nil, "", err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, "", fmt.Errorf("failed to read rules_toml %q: %w", path, err)
		}
		extra = raw
	}
	return rules, extra, source, nil
}

func buildDetectorFromSources(rules, extra []byte, source string, categories map[string]bool, terms []termConfig, allow, disabled []string) (*detect.Detector, error) {
	opts := detect.Options{
		Categories:    categories,
		Allow:         allow,
		DisabledRules: disabled,
		ExtraRules:    extra,
	}
	for _, t := range terms {
		opts.Terms = append(opts.Terms, detect.Term{Text: t.Term, AnyCase: t.AnyCase, WholeWord: t.WholeWord})
	}
	d, err := detect.New(rules, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to create the detector from %s: %w", source, err)
	}
	return d, nil
}

func newDetector(pluginDir string, cfg veilConfig) (*detect.Detector, error) {
	rules, extra, source, err := loadRuleSources(pluginDir, cfg)
	if err != nil {
		return nil, err
	}
	d, err := buildDetectorFromSources(rules, extra, source, cfg.Categories, cfg.Terms, cfg.Allow, cfg.DisabledRules)
	if err != nil {
		return nil, err
	}
	loaded, skipped := d.Stats()
	pluginLog(context.Background(), logLevelInfo, fmt.Sprintf("veil loaded %d rules, %d skipped", loaded, skipped), map[string]any{
		"rules":         loaded,
		"skipped_rules": skipped,
	})
	return d, nil
}
