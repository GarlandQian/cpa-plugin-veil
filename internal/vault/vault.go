// Package vault mints Placeholders and maps them back to the values they
// stand for. Placeholders are deterministic: the same value of the same Kind
// in the same Caller scope always gets the same Placeholder under one key, so
// re-sent history masks to the same text every turn and across restarts.
package vault

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"hash"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"
)

// DefaultLimit is how many values the vault holds before it forgets the
// least recently used half.
const DefaultLimit = 200_000

// hashLengths are the Placeholder hash lengths tried in turn: a value whose
// 8-character Placeholder already stands for another value of its Kind in
// its Caller scope takes the next length.
var hashLengths = []int{8, 12, 16, 20, 52}

// placeholderPattern matches a Placeholder exactly as Veil writes it.
var placeholderPattern = regexp.MustCompile(`\{\{[A-Z][A-Z0-9_]*_(?:[a-z2-7]{52}|[a-z2-7]{20}|[a-z2-7]{16}|[a-z2-7]{12}|[a-z2-7]{8})\}\}`)

// PlaceholderSpans returns the byte spans of the Placeholders already in text.
func PlaceholderSpans(text string) [][]int {
	if !strings.Contains(text, "{{") {
		return nil
	}
	return placeholderPattern.FindAllStringIndex(text, -1)
}

// IsPlaceholder reports whether s is a Placeholder exactly as Veil writes one.
func IsPlaceholder(s string) bool {
	m := placeholderPattern.FindStringIndex(s)
	return m != nil && m[0] == 0 && m[1] == len(s)
}

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// KnownMinLen is the shortest value masked wherever it reappears. Shorter
// values would turn up by chance in unrelated text.
const KnownMinLen = 8

type slot struct {
	scope, placeholder string
}

type valKey struct {
	scope, kind, value string
}

type entry struct {
	kind        string
	value       string
	placeholder string
	used        atomic.Uint64
}

// Vault holds Placeholders and their values, partitioned by Caller scope.
type Vault struct {
	key       []byte
	limit     int
	clock     atomic.Uint64
	hmacPool  sync.Pool
	kindsSnap atomic.Pointer[[]string]

	mu       sync.RWMutex
	entries  map[slot]*entry
	byValue  map[valKey]*entry
	known    map[string]*knownIndex
	scopes   map[string]int
	kinds    map[string]bool
	standIns map[string]map[string]bool // per scope, the Stand-ins minted
}

// New returns an empty vault minting Placeholders under key.
func New(key []byte, limit int) *Vault {
	if limit <= 0 {
		limit = DefaultLimit
	}
	k := append([]byte(nil), key...)
	v := &Vault{
		key:      k,
		limit:    limit,
		entries:  make(map[slot]*entry),
		byValue:  make(map[valKey]*entry),
		known:    make(map[string]*knownIndex),
		scopes:   make(map[string]int),
		kinds:    make(map[string]bool),
		standIns: make(map[string]map[string]bool),
	}
	v.hmacPool = sync.Pool{New: func() any { return hmac.New(sha256.New, k) }}
	empty := []string{}
	v.kindsSnap.Store(&empty)
	return v
}

// standInKinds are the Kinds that go upstream as a Stand-in, with what each
// Stand-in starts with: a user name as eight made-up letters, a public IP
// address as public-ip- and eight (ADR-0004).
var standInKinds = map[string]string{"USERNAME": "", "IP": "public-ip-"}

// standInTries is how many Stand-ins a value may take before it falls back
// to a Placeholder, when each is already another value's.
const standInTries = 8

// Placeholder returns what value goes upstream as in scope, recording it so
// it restores: a Stand-in for a user name or a public IP address, a
// Placeholder for any other Kind.
func (v *Vault) Placeholder(scope, kind, value string) string {
	p, _ := v.Mint(scope, kind, value)
	return p
}

// Mint is Placeholder, and also says whether this call recorded value for
// the first time in scope: a value no request of the scope had before.
func (v *Vault) Mint(scope, kind, value string) (string, bool) {
	if head, ok := standInKinds[kind]; ok {
		if s, created, ok := v.standIn(scope, kind, value, head); ok {
			return s, created
		}
	}
	return v.placeholder(scope, kind, value)
}

// Peek returns what value goes upstream as in scope without recording it,
// for a value a Masking record must tell apart but that never restores:
// one sent as written, or one in a Stopped request.
func (v *Vault) Peek(scope, kind, value string) string {
	if head, ok := standInKinds[kind]; ok {
		return v.standInCandidate(scope, kind, value, head, 0)
	}
	return "{{" + kind + "_" + v.hash(scope, kind, value)[:hashLengths[0]] + "}}"
}

func strBytes(s string) []byte {
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

// lowerASCIIBuf lowercases ASCII word into buf, returning false if word is
// longer than buf.
func lowerASCIIBuf(buf []byte, word string) (string, bool) {
	if len(word) > len(buf) {
		return "", false
	}
	for i := 0; i < len(word); i++ {
		c := word[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	return string(buf[:len(word)]), true
}

// standInCandidate is the i-th Stand-in value may take.
func (v *Vault) standInCandidate(scope, kind, value, head string, i int) string {
	mac := v.hmacPool.Get().(hash.Hash)
	mac.Reset()
	mac.Write(strBytes(scope))
	mac.Write([]byte{0})
	mac.Write([]byte("stand-in"))
	mac.Write([]byte{0})
	mac.Write(strBytes(kind))
	mac.Write([]byte{0})
	mac.Write(strBytes(value))
	mac.Write([]byte{byte(i)})
	var sumBuf [sha256.Size]byte
	sum := mac.Sum(sumBuf[:0])
	v.hmacPool.Put(mac)
	var out [24]byte
	copy(out[:], head)
	for j := 0; j < 8; j++ {
		out[len(head)+j] = 'a' + sum[j]%26
	}
	return string(out[:len(head)+8])
}

// standIn returns value's Stand-in, made from the same key and scope as a
// Placeholder, and whether it was recorded just now, or false when every
// candidate is another value's.
func (v *Vault) standIn(scope, kind, value, head string) (string, bool, bool) {
	vk := valKey{scope, kind, value}
	v.mu.RLock()
	if e, ok := v.byValue[vk]; ok && e.kind == kind && e.value == value && v.standIns[scope][e.placeholder] {
		e.used.Store(v.clock.Add(1))
		p := e.placeholder
		v.mu.RUnlock()
		return p, false, true
	}
	v.mu.RUnlock()

	for i := 0; i < standInTries; i++ {
		candidate := v.standInCandidate(scope, kind, value, head, i)

		v.mu.Lock()
		e, taken := v.entries[slot{scope, candidate}]
		switch {
		case !taken:
			v.add(scope, candidate, kind, value)
			if v.standIns[scope] == nil {
				v.standIns[scope] = map[string]bool{}
			}
			v.standIns[scope][candidate] = true
			v.mu.Unlock()
			return candidate, true, true
		case e.kind == kind && e.value == value:
			e.used.Store(v.clock.Add(1))
			v.mu.Unlock()
			return candidate, false, true
		}
		v.mu.Unlock()
	}
	return "", false, false
}

// IsStandIn reports whether text is a Stand-in of scope, so a detection
// that finds one does not mask it again.
func (v *Vault) IsStandIn(scope, text string) bool {
	var buf [24]byte
	lower, ok := lowerASCIIBuf(buf[:], text)
	if !ok {
		return false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.standIns[scope][lower]
}

// HasStandIns reports whether scope has any Stand-in to restore.
func (v *Vault) HasStandIns(scope string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.standIns[scope]) > 0
}

// LookupStandIn resolves word (in any case) as a Stand-in of scope in one
// lock acquisition, returning the original value and canonical lower-case
// stand-in.
func (v *Vault) LookupStandIn(scope, word string) (value, lower string, ok bool) {
	var buf [24]byte
	lower, ok = lowerASCIIBuf(buf[:], word)
	if !ok {
		return "", "", false
	}
	v.mu.RLock()
	if !v.standIns[scope][lower] {
		v.mu.RUnlock()
		return "", "", false
	}
	e, ok := v.entries[slot{scope, lower}]
	v.mu.RUnlock()
	if !ok {
		return "", "", false
	}
	e.used.Store(v.clock.Add(1))
	return e.value, e.placeholder, true
}

// StandInPrefix reports whether prefix, in any case, starts a Stand-in of
// scope, for a stream that may have cut one in two.
func (v *Vault) StandInPrefix(scope, prefix string) bool {
	var buf [24]byte
	lower, ok := lowerASCIIBuf(buf[:], prefix)
	if !ok {
		return false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	for s := range v.standIns[scope] {
		if strings.HasPrefix(s, lower) {
			return true
		}
	}
	return false
}

// hash is the base32 HMAC a Placeholder of value is cut from.
func (v *Vault) hash(scope, kind, value string) string {
	mac := v.hmacPool.Get().(hash.Hash)
	mac.Reset()
	mac.Write(strBytes(scope))
	mac.Write([]byte{0})
	mac.Write(strBytes(kind))
	mac.Write([]byte{0})
	mac.Write(strBytes(value))
	var sumBuf [sha256.Size]byte
	sum := mac.Sum(sumBuf[:0])
	v.hmacPool.Put(mac)
	var enc [56]byte
	encoding.Encode(enc[:], sum)
	n := encoding.EncodedLen(len(sum))
	for i := 0; i < n; i++ {
		c := enc[i]
		if c >= 'A' && c <= 'Z' {
			enc[i] = c + 'a' - 'A'
		}
	}
	return string(enc[:n])
}

func (v *Vault) placeholder(scope, kind, value string) (string, bool) {
	vk := valKey{scope, kind, value}
	v.mu.RLock()
	if e, ok := v.byValue[vk]; ok && e.kind == kind && e.value == value {
		e.used.Store(v.clock.Add(1))
		p := e.placeholder
		v.mu.RUnlock()
		return p, false
	}
	v.mu.RUnlock()

	hash := v.hash(scope, kind, value)

	v.mu.Lock()
	defer v.mu.Unlock()
	for _, n := range hashLengths {
		p := "{{" + kind + "_" + hash[:n] + "}}"
		e, ok := v.entries[slot{scope, p}]
		if !ok {
			v.add(scope, p, kind, value)
			return p, true
		}
		if e.kind == kind && e.value == value {
			e.used.Store(v.clock.Add(1))
			return p, false
		}
	}
	// Every length is taken by another value: a full 256-bit collision.
	panic("vault: placeholder hash collided at every length")
}

// Lookup returns the value placeholder stands for in scope.
func (v *Vault) Lookup(scope, placeholder string) (string, bool) {
	v.mu.RLock()
	e, ok := v.entries[slot{scope, placeholder}]
	v.mu.RUnlock()
	if !ok {
		return "", false
	}
	e.used.Store(v.clock.Add(1))
	return e.value, true
}

// HasScope reports whether scope has any Placeholder to restore.
func (v *Vault) HasScope(scope string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.scopes[scope] > 0
}

// HasKind reports whether a Placeholder has been minted for kind.
func (v *Vault) HasKind(kind string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.kinds[kind]
}

// HasKindFold reports whether a Placeholder has been minted for kind (ASCII
// case-insensitive, without allocating).
func (v *Vault) HasKindFold(kind string) bool {
	for _, k := range *v.kindsSnap.Load() {
		if strings.EqualFold(k, kind) {
			return true
		}
	}
	return false
}

// KindsReadOnly returns a sorted immutable snapshot of every Kind a
// Placeholder has been minted for. Callers must not mutate the returned slice.
func (v *Vault) KindsReadOnly() []string {
	return *v.kindsSnap.Load()
}

// Kinds returns every Kind a Placeholder has been minted for.
func (v *Vault) Kinds() []string {
	return slices.Clone(*v.kindsSnap.Load())
}

// Len returns how many values the vault holds.
func (v *Vault) Len() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.entries)
}

// add records a new Placeholder; v.mu is held.
func (v *Vault) add(scope, placeholder, kind, value string) {
	if len(v.entries) >= v.limit {
		v.evict()
	}
	e := &entry{kind: kind, value: value, placeholder: placeholder}
	e.used.Store(v.clock.Add(1))
	v.entries[slot{scope, placeholder}] = e
	v.byValue[valKey{scope, kind, value}] = e
	v.scopes[scope]++
	if !v.kinds[kind] {
		v.kinds[kind] = true
		snap := make([]string, 0, len(v.kinds))
		for k := range v.kinds {
			snap = append(snap, k)
		}
		sort.Strings(snap)
		v.kindsSnap.Store(&snap)
	}
	if len(value) >= KnownMinLen {
		idx := v.known[scope]
		if idx == nil {
			idx = newKnownIndex()
			v.known[scope] = idx
		}
		idx.mu.Lock()
		idx.add(kind, value)
		idx.mu.Unlock()
	}
}

// evict forgets the least recently used half of the values and rebuilds the
// known-value indexes from what is left; v.mu is held.
func (v *Vault) evict() {
	type aged struct {
		slot slot
		e    *entry
		used uint64
	}
	all := make([]aged, 0, len(v.entries))
	for s, e := range v.entries {
		all = append(all, aged{s, e, e.used.Load()})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].used < all[j].used })
	for _, a := range all[:len(all)/2] {
		delete(v.entries, a.slot)
		vk := valKey{a.slot.scope, a.e.kind, a.e.value}
		if cur, ok := v.byValue[vk]; ok && cur == a.e {
			delete(v.byValue, vk)
		}
		if v.scopes[a.slot.scope]--; v.scopes[a.slot.scope] == 0 {
			delete(v.scopes, a.slot.scope)
		}
		if m := v.standIns[a.slot.scope]; m != nil {
			delete(m, a.slot.placeholder)
			if len(m) == 0 {
				delete(v.standIns, a.slot.scope)
			}
		}
	}
	v.known = make(map[string]*knownIndex)
	for s, e := range v.entries {
		if len(e.value) < KnownMinLen {
			continue
		}
		idx := v.known[s.scope]
		if idx == nil {
			idx = newKnownIndex()
			v.known[s.scope] = idx
		}
		idx.add(e.kind, e.value)
	}
}

// HasKnown reports whether scope has any Known values to match against.
func (v *Vault) HasKnown(scope string) bool {
	v.mu.RLock()
	_, ok := v.known[scope]
	v.mu.RUnlock()
	return ok
}

// Match is one occurrence of a known value in a text.
type Match struct {
	Start, End int
	Kind       string
}

// KnownMatches finds the Known values of scope in text, longest first at each
// position, never overlapping.
func (v *Vault) KnownMatches(scope, text string) []Match {
	if len(text) < KnownMinLen {
		return nil
	}
	v.mu.RLock()
	idx := v.known[scope]
	v.mu.RUnlock()
	if idx == nil {
		return nil
	}
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	return idx.find(text)
}

// knownIndex finds known values in a text with one table lookup per byte: a
// bitset of the 4-byte grams that start a value rules out almost every
// position, and the rest are looked up by their first 8 bytes.
type knownIndex struct {
	mu     sync.RWMutex
	grams  []uint64
	byHead map[string][]known
}

type known struct {
	kind, value string
}

const gramBits = 18

func newKnownIndex() *knownIndex {
	return &knownIndex{grams: make([]uint64, 1<<gramBits/64), byHead: make(map[string][]known)}
}

func gram(s string) uint32 {
	g := uint32(s[0]) | uint32(s[1])<<8 | uint32(s[2])<<16 | uint32(s[3])<<24
	return (g * 2654435761) >> (32 - gramBits)
}

func (k *knownIndex) add(kind, value string) {
	head := value[:KnownMinLen]
	for _, c := range k.byHead[head] {
		if c.value == value {
			return
		}
	}
	g := gram(value)
	k.grams[g/64] |= 1 << (g % 64)
	list := append(k.byHead[head], known{kind, value})
	// Longest first, so the longest known value wins at a position.
	sort.SliceStable(list, func(i, j int) bool { return len(list[i].value) > len(list[j].value) })
	k.byHead[head] = list
}

func (k *knownIndex) find(text string) []Match {
	var out []Match
	for i := 0; i+KnownMinLen <= len(text); i++ {
		g := gram(text[i:])
		if k.grams[g/64]&(1<<(g%64)) == 0 {
			continue
		}
		for _, c := range k.byHead[text[i:i+KnownMinLen]] {
			if strings.HasPrefix(text[i:], c.value) {
				out = append(out, Match{Start: i, End: i + len(c.value), Kind: c.kind})
				i += len(c.value) - 1
				break
			}
		}
	}
	return out
}
