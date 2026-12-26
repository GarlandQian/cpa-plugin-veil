package main

import (
	"fmt"
	"maps"
	"sync"

	"github.com/GarlandQian/cpa-plugin-veil/internal/mask"
)

type previewOverride struct {
	Categories    map[string]bool   `json:"categories,omitempty"`
	Actions       map[string]string `json:"actions,omitempty"`
	Terms         []string          `json:"terms,omitempty"`
	Allow         []string          `json:"allow,omitempty"`
	DisabledRules []string          `json:"disabled_rules,omitempty"`
}

type resolvedPolicy struct {
	masker *mask.Masker
	names  []string
}

type policyRouter struct {
	baseCfg     veilConfig
	baseActions map[string]mask.Action
	baseMasker  *mask.Masker
	rules       []byte
	extraRules  []byte
	source      string
	policies    []policyConfig

	mu     sync.RWMutex
	byMask map[uint64]*resolvedPolicy
}

func newPolicyRouter(cfg veilConfig, baseActions map[string]mask.Action, baseMasker *mask.Masker, rules, extraRules []byte, source string) (*policyRouter, error) {
	pr := &policyRouter{
		baseCfg:     cfg,
		baseActions: baseActions,
		baseMasker:  baseMasker,
		rules:       rules,
		extraRules:  extraRules,
		source:      source,
		policies:    cfg.Policies,
	}
	if len(cfg.Policies) == 0 {
		return pr, nil
	}
	pr.byMask = make(map[uint64]*resolvedPolicy)
	// Eagerly validate every individual policy overlay against the base config
	// so typos fail at registration or hot reload instead of at request time.
	for i := range cfg.Policies {
		bit := uint64(1) << uint(i)
		if _, err := pr.build(bit); err != nil {
			return nil, fmt.Errorf("policies[%d]: %w", i, err)
		}
	}
	return pr, nil
}

func (pr *policyRouter) matchMask(model, requestedModel, format string) uint64 {
	if pr == nil || len(pr.policies) == 0 {
		return 0
	}
	nf := normalizeFormat(format)
	var m uint64
	for i := range pr.policies {
		pol := &pr.policies[i]
		if len(pol.SkipFormats) > 0 && matchesAnyFormat(pol.SkipFormats, nf) {
			continue
		}
		if len(pol.Formats) > 0 && !matchesAnyFormat(pol.Formats, nf) {
			continue
		}
		if len(pol.SkipModels) > 0 && matchesAnyModel(pol.SkipModels, model, requestedModel) {
			continue
		}
		if len(pol.Models) > 0 && !matchesAnyModel(pol.Models, model, requestedModel) {
			continue
		}
		m |= uint64(1) << uint(i)
	}
	return m
}

func (pr *policyRouter) resolve(fallback *mask.Masker, model, requestedModel, format string) (*mask.Masker, []string) {
	if pr == nil || len(pr.policies) == 0 {
		return fallback, nil
	}
	bitmask := pr.matchMask(model, requestedModel, format)
	if bitmask == 0 {
		return fallback, nil
	}
	pr.mu.RLock()
	rp := pr.byMask[bitmask]
	pr.mu.RUnlock()
	if rp != nil {
		return rp.masker, rp.names
	}
	rp, err := pr.build(bitmask)
	if err != nil {
		return fallback, nil
	}
	pr.mu.Lock()
	if existing := pr.byMask[bitmask]; existing != nil {
		rp = existing
	} else {
		pr.byMask[bitmask] = rp
	}
	pr.mu.Unlock()
	return rp.masker, rp.names
}

func (pr *policyRouter) build(bitmask uint64) (*resolvedPolicy, error) {
	cats := maps.Clone(pr.baseCfg.Categories)
	if cats == nil {
		cats = map[string]bool{}
	}
	actions := maps.Clone(pr.baseActions)
	if actions == nil {
		actions = map[string]mask.Action{}
	}
	terms := append([]termConfig(nil), pr.baseCfg.Terms...)
	allow := append([]string(nil), pr.baseCfg.Allow...)
	disabled := append([]string(nil), pr.baseCfg.DisabledRules...)
	var names []string

	for i := range pr.policies {
		if bitmask&(uint64(1)<<uint(i)) == 0 {
			continue
		}
		pol := &pr.policies[i]
		name := pol.Name
		if name == "" {
			name = fmt.Sprintf("policy-%d", i+1)
		}
		names = append(names, name)
		for k, v := range pol.Categories {
			cats[k] = v
		}
		polActions, err := parseActionsMap(pol.Actions)
		if err != nil {
			return nil, err
		}
		for k, v := range polActions {
			if v == mask.Mask {
				delete(actions, k)
			} else {
				actions[k] = v
			}
		}
		terms = append(terms, pol.Terms...)
		allow = append(allow, pol.Allow...)
		disabled = append(disabled, pol.DisabledRules...)
	}
	d, err := buildDetectorFromSources(pr.rules, pr.extraRules, pr.source, cats, terms, allow, disabled)
	if err != nil {
		return nil, err
	}
	policyKey := fmt.Sprintf("p:%x", bitmask)
	return &resolvedPolicy{
		masker: pr.baseMasker.WithPolicyKey(d, actions, policyKey),
		names:  names,
	}, nil
}

func (pr *policyRouter) resolveOverlay(model, requestedModel, format string, override *previewOverride) (*mask.Masker, []string, error) {
	base, names := pr.resolve(pr.baseMasker, model, requestedModel, format)
	if override == nil {
		return base, names, nil
	}
	cats := maps.Clone(pr.baseCfg.Categories)
	if cats == nil {
		cats = map[string]bool{}
	}
	actions := maps.Clone(pr.baseActions)
	if actions == nil {
		actions = map[string]mask.Action{}
	}
	terms := append([]termConfig(nil), pr.baseCfg.Terms...)
	allow := append([]string(nil), pr.baseCfg.Allow...)
	disabled := append([]string(nil), pr.baseCfg.DisabledRules...)

	bitmask := pr.matchMask(model, requestedModel, format)
	for i := range pr.policies {
		if bitmask&(uint64(1)<<uint(i)) == 0 {
			continue
		}
		pol := &pr.policies[i]
		for k, v := range pol.Categories {
			cats[k] = v
		}
		polActions, err := parseActionsMap(pol.Actions)
		if err != nil {
			return nil, nil, err
		}
		for k, v := range polActions {
			if v == mask.Mask {
				delete(actions, k)
			} else {
				actions[k] = v
			}
		}
		terms = append(terms, pol.Terms...)
		allow = append(allow, pol.Allow...)
		disabled = append(disabled, pol.DisabledRules...)
	}
	for k, v := range override.Categories {
		cats[k] = v
	}
	if len(override.Actions) > 0 {
		ovActions, err := parseActionsMap(override.Actions)
		if err != nil {
			return nil, nil, err
		}
		for k, v := range ovActions {
			if v == mask.Mask {
				delete(actions, k)
			} else {
				actions[k] = v
			}
		}
	}
	for _, t := range override.Terms {
		terms = append(terms, termConfig{Term: t})
	}
	allow = append(allow, override.Allow...)
	disabled = append(disabled, override.DisabledRules...)
	d, err := buildDetectorFromSources(pr.rules, pr.extraRules, pr.source, cats, terms, allow, disabled)
	if err != nil {
		return nil, nil, err
	}
	return pr.baseMasker.WithPolicyKey(d, actions, "preview"), names, nil
}
