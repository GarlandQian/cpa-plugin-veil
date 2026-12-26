// Package mask replaces the sensitive values of a request with their
// Placeholders.
package mask

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"hash"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/GarlandQian/cpa-plugin-veil/internal/detect"
	"github.com/GarlandQian/cpa-plugin-veil/internal/fields"
	"github.com/GarlandQian/cpa-plugin-veil/internal/jsontree"
	"github.com/GarlandQian/cpa-plugin-veil/internal/vault"
)

// Action is what Veil does with a value of a Kind.
type Action string

const (
	// Mask replaces the value with its Placeholder; the default.
	Mask Action = "mask"
	// Block stops the whole request.
	Block Action = "block"
	// Warn lets the value through and reports it.
	Warn Action = "warn"
)

// ErrMalformed is returned for a body that starts like JSON but does not
// parse, so Veil cannot tell what in it is sensitive.
var ErrMalformed = errors.New("request body is not valid JSON")

// Masker masks requests with one detector, one vault and one set of Actions.
type Masker struct {
	detector  *detect.Detector
	vault     *vault.Vault
	sent      *sentForms
	actions   map[string]Action
	policyKey string
	hasBlock  bool
	hasWarn   bool
	// values says Report.Values is wanted, for a Masking record
	values bool
}

// New returns a Masker that masks every Kind.
func New(d *detect.Detector, v *vault.Vault) *Masker {
	return &Masker{detector: d, vault: v, sent: newSentForms()}
}

// WithPolicy returns a Masker that detects with d, acts on Kinds as actions
// say (Mask where they say nothing) and shares m's vault and Sent forms, for
// a config reload.
func (m *Masker) WithPolicy(d *detect.Detector, actions map[string]Action) *Masker {
	return m.WithPolicyKey(d, actions, "")
}

// WithPolicyKey returns a Masker like WithPolicy, isolating Sent forms by
// policyKey when non-empty while sharing m's vault and Sent forms store.
func (m *Masker) WithPolicyKey(d *detect.Detector, actions map[string]Action, policyKey string) *Masker {
	var hasBlock, hasWarn bool
	for _, a := range actions {
		switch a {
		case Block:
			hasBlock = true
		case Warn:
			hasWarn = true
		}
	}
	return &Masker{
		detector:  d,
		vault:     m.vault,
		sent:      m.sent,
		actions:   actions,
		policyKey: policyKey,
		hasBlock:  hasBlock,
		hasWarn:   hasWarn,
		values:    m.values,
	}
}

// WithValues returns m, telling each value in Report.Values when on.
func (m *Masker) WithValues(on bool) *Masker {
	c := *m
	c.values = on
	return &c
}

func (m *Masker) action(kind string) Action {
	if len(m.actions) == 0 {
		return Mask
	}
	if a, ok := m.actions[kind]; ok {
		return a
	}
	return Mask
}

// Report says what Veil found in a request, per Action: the JSON paths of the
// fields, in document order, and how many values of each Kind. It never holds
// a value.
type Report struct {
	Paths  []string
	Counts map[string]int
	// Warned are values let through by the warn Action.
	WarnedPaths  []string
	Warned       map[string]int
	BlockedPaths []string
	Blocked      map[string]int
	// Values tells each value one by one, with a Masker WithValues; a
	// Stopped request's have no Snip.
	Values []Value
}

// Total returns how many values were masked.
func (r Report) Total() int {
	return total(r.Counts)
}

func total(counts map[string]int) int {
	n := 0
	for _, c := range counts {
		n += c
	}
	return n
}

// tally adds one value of kind found at path to a count and a path list.
func tally(counts map[string]int, paths *[]string, kind, path string) {
	counts[kind]++
	if n := len(*paths); n == 0 || (*paths)[n-1] != path {
		for _, p := range *paths {
			if p == path {
				return
			}
		}
		*paths = append(*paths, path)
	}
}

// parallelMin is how much text a request must have to detect for its
// fields to be detected side by side; less goes quicker on one core.
const parallelMin = 64 << 10

// detectAll finds the values of the fields todo, by their index in fs.
// Detecting is most of what masking a request seen for the first time
// costs, an agent's long history say, and each field's is its own, so the
// fields are detected side by side, the longest first.
func (m *Masker) detectAll(fs []*fields.Field, todo []int) [][]span {
	out := make([][]span, len(fs))
	one := func(i int) {
		f := fs[i]
		rawHits := m.detector.DetectField(f.Key, f.Text)
		if len(rawHits) == 0 {
			return
		}
		hits := make([]span, len(rawHits))
		for j, h := range rawHits {
			hits[j] = span{h.Start, h.End, string(h.Kind), h.Rule}
		}
		out[i] = hits
	}
	size := 0
	for _, i := range todo {
		size += len(fs[i].Text)
	}
	workers := min(runtime.GOMAXPROCS(0), len(todo))
	if size < parallelMin || workers < 2 {
		for _, i := range todo {
			one(i)
		}
		return out
	}
	order := slices.Clone(todo)
	sort.SliceStable(order, func(a, b int) bool { return len(fs[order[a]].Text) > len(fs[order[b]].Text) })
	var next atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := int(next.Add(1)) - 1; n < len(order); n = int(next.Add(1)) - 1 {
				one(order[n])
			}
		}()
	}
	wg.Wait()
	return out
}

// minFieldLen is the shortest string worth looking at: nothing Veil detects
// is shorter.
const minFieldLen = 4

// span is one value of a field to mask, and the rule that found it.
type span struct {
	start, end int
	kind       string
	rule       string
}

// Mask returns body with its sensitive values replaced by their Placeholders
// in scope, or nil when nothing changed. A body that is not a JSON object
// passes through.
//
// A field already sent upstream in scope keeps its Sent form. Any other
// field is masked where the rules find values and wherever a Known value of
// scope reappears, which includes every value found anywhere in this
// request: a secret found by its context in one place is masked where it
// appears without context too.
func (m *Masker) Mask(scope string, body []byte) ([]byte, Report, error) {
	doc, err := jsontree.Parse(body)
	if err != nil {
		if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
			return nil, Report{}, ErrMalformed
		}
		return nil, Report{}, nil
	}
	if doc.Root.Kind != jsontree.Object {
		return nil, Report{}, nil
	}
	w := fields.Walk(doc)
	if len(w.Fields) == 0 {
		return nil, Report{}, nil
	}

	type pending struct {
		idx       int
		key       [sha256.Size]byte
		hits      []span
		phSpans   [][]int
		phChecked bool
	}
	spans := make([][]span, len(w.Fields))
	keys := make([][sha256.Size]byte, len(w.Fields))
	var todo []int // the fields to detect
	sha := sha256.New()
	for i, f := range w.Fields {
		if len(f.Text) < minFieldLen {
			continue
		}
		keys[i] = sentKey(sha, m.policyKey, scope, f.Text)
		if frozen, ok := m.sent.get(keys[i]); ok {
			spans[i] = frozen
			continue
		}
		todo = append(todo, i)
	}
	detected := m.detectAll(w.Fields, todo)

	fresh := make([]pending, len(todo))
	// minted are the Placeholders this request recorded for the first time
	var minted map[string]bool
	if m.values {
		minted = map[string]bool{}
	}
	hasStandIns := m.vault.HasStandIns(scope)
	hasKnown := m.vault.HasKnown(scope)
	for ti, i := range todo {
		f := w.Fields[i]
		hits := detected[i]
		var phSpans [][]int
		var phChecked bool
		if len(hits) > 0 {
			phSpans = vault.PlaceholderSpans(f.Text)
			phChecked = true
			hits = outsidePlaceholderSpans(phSpans, hits)
			if hasStandIns && len(hits) > 0 {
				hits = m.notStandIns(scope, f.Text, hits)
			}
			// Minting makes the value Known, so it is masked across the request.
			for _, h := range hits {
				if m.action(h.kind) == Mask {
					if p, created := m.vault.Mint(scope, h.kind, f.Text[h.start:h.end]); created && m.values {
						minted[p] = true
					}
				}
			}
			if !hasKnown && m.vault.HasKnown(scope) {
				hasKnown = true
			}
		}
		fresh[ti] = pending{idx: i, key: keys[i], hits: hits, phSpans: phSpans, phChecked: phChecked}
	}
	for ti := range fresh {
		p := &fresh[ti]
		i := p.idx
		if !hasKnown || len(w.Fields[i].Text) < vault.KnownMinLen {
			spans[i] = p.hits
			continue
		}
		f := w.Fields[i]
		matches := m.vault.KnownMatches(scope, f.Text)
		if len(matches) == 0 {
			spans[i] = p.hits
			continue
		}
		var known []span
		for _, k := range matches {
			// A value allowed since it became Known is let through too.
			if !m.detector.AllowedKind(detect.Kind(k.Kind), f.Text[k.Start:k.End]) {
				known = append(known, span{k.Start, k.End, k.Kind, RuleKnown})
			}
		}
		if len(known) == 0 {
			spans[i] = p.hits
			continue
		}
		if !p.phChecked {
			p.phSpans = vault.PlaceholderSpans(f.Text)
		}
		known = outsidePlaceholderSpans(p.phSpans, known)
		if len(p.hits) == 0 {
			spans[i] = known
		} else {
			spans[i] = merge(p.hits, known)
		}
	}

	report := Report{Counts: map[string]int{}, Warned: map[string]int{}, Blocked: map[string]int{}}
	if m.hasBlock {
		for i, f := range w.Fields {
			for _, s := range spans[i] {
				if m.action(s.kind) == Block {
					tally(report.Blocked, &report.BlockedPaths, s.kind, f.Path)
				}
			}
		}
	}
	var values *valueSet
	if m.values {
		values = newValueSet()
	}
	if len(report.Blocked) > 0 {
		// The request never goes out, so nothing of it was sent.
		if values != nil {
			for i, f := range w.Fields {
				if len(spans[i]) == 0 {
					continue
				}
				reps := make([]string, len(spans[i]))
				for j, s := range spans[i] {
					if raw := f.Text[s.start:s.end]; m.action(s.kind) == Mask {
						reps[j] = m.vault.Placeholder(scope, s.kind, raw)
					} else {
						reps[j] = m.vault.Peek(scope, s.kind, raw)
					}
				}
				values.addField(f.Text, f.Path, spans[i], reps, m.action, minted, false, "", nil)
			}
			report.Values = values.list
		}
		return nil, report, nil
	}
	if len(fresh) > 0 {
		m.sent.mu.Lock()
		for _, p := range fresh {
			m.sent.store(p.key, spans[p.idx])
		}
		m.sent.mu.Unlock()
	}

	for i, f := range w.Fields {
		fieldSpans := spans[i]
		if len(fieldSpans) == 0 {
			continue
		}
		var b strings.Builder
		b.Grow(len(f.Text) + len(fieldSpans)*16)
		prev := 0
		var reps []string
		var offsets [][2]int
		if values != nil {
			reps = make([]string, len(fieldSpans))
			offsets = make([][2]int, len(fieldSpans))
		}
		sawWarn := false
		for j, s := range fieldSpans {
			raw := f.Text[s.start:s.end]
			if m.hasWarn && m.action(s.kind) == Warn {
				sawWarn = true
				tally(report.Warned, &report.WarnedPaths, s.kind, f.Path)
				if values != nil {
					reps[j] = m.vault.Peek(scope, s.kind, raw)
				}
				continue
			}
			p := m.vault.Placeholder(scope, s.kind, raw)
			b.WriteString(f.Text[prev:s.start])
			if values != nil {
				reps[j] = p
				offsets[j][0] = b.Len()
				b.WriteString(p)
				offsets[j][1] = b.Len()
			} else {
				b.WriteString(p)
			}
			prev = s.end
			tally(report.Counts, &report.Paths, s.kind, f.Path)
		}
		var maskedText string
		if prev > 0 {
			b.WriteString(f.Text[prev:])
			maskedText = b.String()
			f.Doc.SetString(f.Value, maskedText)
		}
		if values != nil {
			if sawWarn {
				values.addField(f.Text, f.Path, fieldSpans, reps, m.action, minted, true, "", nil)
			} else {
				values.addField(f.Text, f.Path, fieldSpans, reps, m.action, minted, true, maskedText, offsets)
			}
		}
	}
	w.Commit()
	if values != nil {
		report.Values = values.list
	}
	if !doc.Changed() {
		return nil, report, nil
	}
	return doc.Bytes(), report, nil
}

// notStandIns drops the hits that are a Stand-in already: a home folder
// masked once reads /Users/qmzvkrta, which the home rule finds again.
func (m *Masker) notStandIns(scope, text string, hits []span) []span {
	if len(hits) == 0 || !m.vault.HasStandIns(scope) {
		return hits
	}
	out := hits[:0]
	for _, h := range hits {
		if !m.vault.IsStandIn(scope, text[h.start:h.end]) {
			out = append(out, h)
		}
	}
	return out
}

func sentKey(h hash.Hash, policyKey, scope, text string) [sha256.Size]byte {
	h.Reset()
	if policyKey != "" {
		h.Write(unsafe.Slice(unsafe.StringData(policyKey), len(policyKey)))
		h.Write([]byte{0})
	}
	h.Write(unsafe.Slice(unsafe.StringData(scope), len(scope)))
	h.Write([]byte{0})
	h.Write(unsafe.Slice(unsafe.StringData(text), len(text)))
	var key [sha256.Size]byte
	h.Sum(key[:0])
	return key
}

// outsidePlaceholders drops spans that touch a Placeholder already in text.
func outsidePlaceholders(text string, spans []span) []span {
	if len(spans) == 0 {
		return spans
	}
	return outsidePlaceholderSpans(vault.PlaceholderSpans(text), spans)
}

func outsidePlaceholderSpans(placeholders [][]int, spans []span) []span {
	if len(placeholders) == 0 || len(spans) == 0 {
		return spans
	}
	out := spans[:0]
	for _, s := range spans {
		inside := false
		for _, p := range placeholders {
			if s.start < p[1] && s.end > p[0] {
				inside = true
				break
			}
		}
		if !inside {
			out = append(out, s)
		}
	}
	return out
}

// merge adds the known spans that do not overlap a rule hit, ordered by
// start.
func merge(hits, known []span) []span {
	out := append([]span(nil), hits...)
	for _, k := range known {
		overlaps := false
		for _, h := range hits {
			if k.start < h.end && k.end > h.start {
				overlaps = true
				break
			}
		}
		if !overlaps {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out
}

// sentForms remembers, per Caller scope and text, the spans a text was
// masked at the first time it went upstream, in two bounded generations.
type sentForms struct {
	mu    sync.RWMutex
	cur   map[[sha256.Size]byte][]span
	prev  map[[sha256.Size]byte][]span
	dir   string
	dirty atomic.Bool
}

// sentGenSize is how many texts one generation holds.
const sentGenSize = 1 << 17

func newSentForms() *sentForms {
	return &sentForms{cur: make(map[[sha256.Size]byte][]span)}
}

func (s *sentForms) get(key [sha256.Size]byte) ([]span, bool) {
	s.mu.RLock()
	spans, ok := s.cur[key]
	s.mu.RUnlock()
	if ok {
		return spans, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if spans, ok = s.cur[key]; ok {
		return spans, true
	}
	spans, ok = s.prev[key]
	if ok {
		s.store(key, spans)
	}
	return spans, ok
}

func (s *sentForms) put(key [sha256.Size]byte, spans []span) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store(key, spans)
}

func (s *sentForms) store(key [sha256.Size]byte, spans []span) {
	if len(s.cur) >= sentGenSize {
		s.prev = s.cur
		s.cur = make(map[[sha256.Size]byte][]span, sentGenSize)
	}
	s.cur[key] = spans
	s.dirty.Store(true)
}
