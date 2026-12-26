package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/GarlandQian/cpa-plugin-veil/internal/records"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

var pluginVersion = "0.10.0"

func (i *pluginInstance) configure(configYAML []byte, pluginDir string) (*veilPlugin, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return nil, fmt.Errorf("veil instance is closed")
	}
	cfg, removed, errParse := parseConfig(configYAML)
	if errParse != nil {
		return nil, errParse
	}
	if len(removed) > 0 {
		pluginLog(context.Background(), logLevelWarn, "veil ignores removed config field(s): "+strings.Join(removed, ", ")+"; delete them from plugins.configs.veil", map[string]any{
			"removed_fields": removed,
		})
	}
	pluginDir, errDir := i.resolvePluginDir(cfg.BaseDir, pluginDir)
	if errDir != nil {
		return nil, errDir
	}

	rules, extra, source, errRules := loadRuleSources(pluginDir, cfg)
	if errRules != nil {
		return nil, errRules
	}
	d, errDetector := buildDetectorFromSources(rules, extra, source, cfg.Categories, cfg.Terms, cfg.Allow, cfg.DisabledRules)
	if errDetector != nil {
		return nil, errDetector
	}
	loaded, skipped := d.Stats()
	pluginLog(context.Background(), logLevelInfo, fmt.Sprintf("veil loaded %d rules, %d skipped", loaded, skipped), map[string]any{
		"rules":         loaded,
		"skipped_rules": skipped,
	})
	actions, errActions := cfg.actions()
	if errActions != nil {
		return nil, errActions
	}
	key, errKey := cfg.configuredKey()
	if errKey != nil {
		return nil, errKey
	}
	// Validate policy overlays before mutating instance state so a rejected
	// reload leaves the running instance completely untouched.
	if i.vault != nil && len(cfg.Policies) > 0 {
		if _, errPol := newPolicyRouter(cfg, actions, i.masker.WithValues(cfg.recordsOn()), rules, extra, source); errPol != nil {
			return nil, errPol
		}
	}
	if errState := i.configureMasking(pluginDir, key, d, actions); errState != nil {
		return nil, errState
	}
	i.explicitKey = len(key) > 0
	if i.alerts != nil {
		i.alerts.configure(cfg.Alerts)
	}
	if cfg.recordsOn() && i.records == nil {
		i.records = records.New()
	}
	if i.records != nil {
		i.records.SetDir(pluginDir)
	}
	baseMasker := i.masker.WithValues(cfg.recordsOn())
	policies, errPol := newPolicyRouter(cfg, actions, baseMasker, rules, extra, source)
	if errPol != nil {
		return nil, errPol
	}
	p := &veilPlugin{
		cfg:          cfg,
		pluginDir:    pluginDir,
		masker:       baseMasker,
		policies:     policies,
		vault:        i.vault,
		trips:        i.trips,
		telemetry:    i.telemetry,
		alerts:       i.alerts,
		rulesLoaded:  loaded,
		rulesSkipped: skipped,
	}
	if cfg.recordsOn() {
		p.records = i.records
	}

	return p, nil
}

func pluginMetadata() pluginapi.Metadata {
	return pluginapi.Metadata{
		Name:             pluginName,
		Version:          pluginVersion,
		Author:           "GarlandQian",
		GitHubRepository: "https://github.com/GarlandQian/cpa-plugin-veil",
		ConfigFields: []pluginapi.ConfigField{
			{
				Name:        "key",
				Type:        pluginapi.ConfigFieldTypeString,
				Description: "Secret placeholder key: 64 hexadecimal characters (32 random bytes). Keep it in config.yaml for stable placeholders across restarts; changing it requires a CPA restart, or a full disable and re-enable of the plugin.",
			},
			{
				Name:        "base_dir",
				Type:        pluginapi.ConfigFieldTypeString,
				Description: "Persistent directory for relative rule paths, rules/gitleaks.toml and veil.key (when key is unset). Relative to the host working directory. Set this when the host loads a shadow copy.",
			},
			{
				Name:        "gitleaks_toml",
				Type:        pluginapi.ConfigFieldTypeString,
				Description: "Path to a gitleaks.toml that replaces the built-in rules. Empty uses built-in rules; to add rules, use rules_toml.",
			},
			{
				Name:        "rules_toml",
				Type:        pluginapi.ConfigFieldTypeString,
				Description: "Path to extra gitleaks rules added to the built-in ones. A rule may set kind to name its own kind.",
			},
			{
				Name:        "disabled_rules",
				Type:        pluginapi.ConfigFieldTypeArray,
				Description: "Rule IDs to turn off, built-in or gitleaks.",
			},
			{
				Name:        "categories",
				Type:        pluginapi.ConfigFieldTypeObject,
				Description: "Turn categories on or off: secrets, personal, ssn, passport, iban, birthday, mac, serial (on); home, userhost, ip, bucket, uscc (off).",
			},
			{
				Name:        "terms",
				Type:        pluginapi.ConfigFieldTypeArray,
				Description: "Words to mask wherever they appear, as TERM: a string, or {term, any_case, whole_word}.",
			},
			{
				Name:        "allow",
				Type:        pluginapi.ConfigFieldTypeArray,
				Description: "Values never to mask (exact case-insensitive, or '*' wildcard with at least 4 non-wildcard chars for non-secret/non-term detections).",
			},
			{
				Name:        "actions",
				Type:        pluginapi.ConfigFieldTypeObject,
				Description: "What to do per kind (EMAIL, SECRET, ...): mask (default), block the request, or warn and let it through.",
			},
			{
				Name:        "models",
				Type:        pluginapi.ConfigFieldTypeArray,
				Description: "Model IDs or glob patterns (*, ?) to mask (empty: all models).",
			},
			{
				Name:        "skip_models",
				Type:        pluginapi.ConfigFieldTypeArray,
				Description: "Model IDs or glob patterns (*, ?) to skip masking for.",
			},
			{
				Name:        "formats",
				Type:        pluginapi.ConfigFieldTypeArray,
				Description: "Source format names (aliases supported) to mask (empty: all formats).",
			},
			{
				Name:        "skip_formats",
				Type:        pluginapi.ConfigFieldTypeArray,
				Description: "Source format names (aliases supported) to skip masking for.",
			},
			{
				Name:        "policies",
				Type:        pluginapi.ConfigFieldTypeArray,
				Description: "Tiered policy overlays matched in order ({name, models, skip_models, formats, skip_formats, categories, actions, terms, allow, disabled_rules}).",
			},
			{
				Name:        "alerts",
				Type:        pluginapi.ConfigFieldTypeObject,
				Description: "Zero-plaintext async webhook alerts ({webhook_url, events: [block|warn|error], timeout_ms, headers}).",
			},
			{
				Name:        "records",
				Type:        pluginapi.ConfigFieldTypeBoolean,
				Description: "Keep a Masking record of each request that had a value masked, warned about or blocked, never the value itself. On unless false. Records go to disk only under base_dir, or the plugin directory where CPA loads the library from it.",
			},
		},
	}
}
