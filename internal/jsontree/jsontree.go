// Package jsontree parses a JSON document into a tree of byte spans, so a
// caller can rewrite chosen strings and copy every other byte through as it
// was: key order, number spelling, escapes and whitespace all survive.
//
// Decoding into map[string]any and encoding again would reorder keys, turn
// large integers into floats and re-escape HTML, and would copy every base64
// image through Go values on the way.
package jsontree

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sort"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

// Kind is the JSON type of a Value.
type Kind uint8

const (
	Null Kind = iota
	Bool
	Number
	String
	Array
	Object
)

// maxDepth bounds nesting, as encoding/json does, so a hostile body cannot
// exhaust the stack.
const maxDepth = 10000

// Value is one JSON value and its span in the source.
type Value struct {
	Kind    Kind
	Start   int // first byte of the value, the opening quote for a string
	End     int // one past the last byte
	Members []Member
	Items   []*Value
	escaped bool // a string holding a backslash escape
}

// Member is one key of an object, in document order.
type Member struct {
	Key   string
	Value *Value
}

// Get returns the value of the last member named key, as JSON decoders read
// a duplicated key, or nil.
func (v *Value) Get(key string) *Value {
	if v == nil || v.Kind != Object {
		return nil
	}
	for i := len(v.Members) - 1; i >= 0; i-- {
		if v.Members[i].Key == key {
			return v.Members[i].Value
		}
	}
	return nil
}

// All returns the value of every member named key, duplicates included.
func (v *Value) All(key string) []*Value {
	if v == nil || v.Kind != Object {
		return nil
	}
	var out []*Value
	for _, m := range v.Members {
		if m.Key == key {
			out = append(out, m.Value)
		}
	}
	return out
}

// Doc is a parsed document and the string replacements made to it.
type Doc struct {
	Root  *Value
	src   []byte
	edits []edit
}

type edit struct {
	start, end int
	text       []byte
}

// Parse parses src, which must be exactly one JSON value.
func Parse(src []byte) (*Doc, error) {
	chunkCap := len(src) / 32
	if chunkCap < 8 {
		chunkCap = 8
	} else if chunkCap > valueChunkSize {
		chunkCap = valueChunkSize
	}
	p := &parser{src: src, chunkCap: chunkCap}
	p.space()
	root, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.space()
	if p.pos != len(src) {
		return nil, p.fail("trailing data")
	}
	return &Doc{Root: root, src: src}, nil
}

// Text returns the decoded text of a string value.
func (d *Doc) Text(v *Value) (string, bool) {
	if v == nil || v.Kind != String {
		return "", false
	}
	if !v.escaped {
		return string(d.src[v.Start+1 : v.End-1]), true
	}
	return UnescapeString(d.src[v.Start:v.End])
}

func unhex(c byte) (rune, bool) {
	switch {
	case c >= '0' && c <= '9':
		return rune(c - '0'), true
	case c >= 'a' && c <= 'f':
		return rune(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return rune(c-'A') + 10, true
	default:
		return 0, false
	}
}

func parseHex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var v rune
	for i := 0; i < 4; i++ {
		d, ok := unhex(b[i])
		if !ok {
			return 0, false
		}
		v = (v << 4) | d
	}
	return v, true
}

// UnescapeString decodes a quoted JSON string literal directly, avoiding
// encoding/json reflection and matching its UTF-8/surrogate handling.
func UnescapeString(raw []byte) (string, bool) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", false
	}
	body := raw[1 : len(raw)-1]
	dst := make([]byte, 0, len(body))
	seg := 0
	for i := 0; i < len(body); {
		c := body[i]
		if c == '\\' {
			dst = append(dst, body[seg:i]...)
			i++
			if i >= len(body) {
				return "", false
			}
			switch body[i] {
			case '"', '\\', '/':
				dst = append(dst, body[i])
				i++
			case 'b':
				dst = append(dst, '\b')
				i++
			case 'f':
				dst = append(dst, '\f')
				i++
			case 'n':
				dst = append(dst, '\n')
				i++
			case 'r':
				dst = append(dst, '\r')
				i++
			case 't':
				dst = append(dst, '\t')
				i++
			case 'u':
				if i+5 > len(body) {
					return "", false
				}
				r1, ok := parseHex4(body[i+1 : i+5])
				if !ok {
					return "", false
				}
				i += 5
				if utf16.IsSurrogate(r1) {
					if i+6 <= len(body) && body[i] == '\\' && body[i+1] == 'u' {
						if r2, ok := parseHex4(body[i+2 : i+6]); ok {
							combined := utf16.DecodeRune(r1, r2)
							if combined != utf8.RuneError {
								dst = utf8.AppendRune(dst, combined)
								i += 6
								seg = i
								continue
							}
						}
					}
					dst = utf8.AppendRune(dst, utf8.RuneError)
				} else {
					dst = utf8.AppendRune(dst, r1)
				}
			default:
				return "", false
			}
			seg = i
			continue
		}
		if c < 0x20 {
			return "", false
		}
		if c < utf8.RuneSelf {
			i++
			continue
		}
		r, size := utf8.DecodeRune(body[i:])
		if r == utf8.RuneError && size == 1 {
			dst = append(dst, body[seg:i]...)
			dst = utf8.AppendRune(dst, utf8.RuneError)
			i++
			seg = i
			continue
		}
		i += size
	}
	dst = append(dst, body[seg:]...)
	if len(dst) == 0 {
		return "", true
	}
	return unsafe.String(unsafe.SliceData(dst), len(dst)), true
}

// Raw returns the source bytes of v as they were written.
func (d *Doc) Raw(v *Value) string {
	return string(d.src[v.Start:v.End])
}

// ResetEdits drops every replacement made so far.
func (d *Doc) ResetEdits() {
	d.edits = nil
}

// IsTrue reports whether v is the literal true.
func (d *Doc) IsTrue(v *Value) bool {
	return v != nil && v.Kind == Bool && d.src[v.Start] == 't'
}

// SetString replaces the string value v with text.
func (d *Doc) SetString(v *Value, text string) {
	d.edits = append(d.edits, edit{start: v.Start, end: v.End, text: AppendString(nil, text)})
}

// Changed reports whether any value was replaced.
func (d *Doc) Changed() bool {
	return len(d.edits) > 0
}

// Bytes returns the document with every replacement applied.
func (d *Doc) Bytes() []byte {
	if len(d.edits) == 0 {
		return d.src
	}
	sort.Slice(d.edits, func(i, j int) bool { return d.edits[i].start < d.edits[j].start })
	size := len(d.src)
	for _, e := range d.edits {
		size += len(e.text) - (e.end - e.start)
	}
	out := make([]byte, 0, size)
	prev := 0
	for _, e := range d.edits {
		out = append(out, d.src[prev:e.start]...)
		out = append(out, e.text...)
		prev = e.end
	}
	return append(out, d.src[prev:]...)
}

// AppendString appends s as a JSON string. Unlike encoding/json it leaves
// <, > and & alone; invalid UTF-8 becomes U+FFFD as it does there.
func AppendString(dst []byte, s string) []byte {
	const hex = "0123456789abcdef"
	dst = slices.Grow(dst, len(s)+2)
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' {
				i++
				continue
			}
			dst = append(dst, s[start:i]...)
			switch c {
			case '"', '\\':
				dst = append(dst, '\\', c)
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			dst = append(dst, s[start:i]...)
			dst = append(dst, `�`...)
			i++
			start = i
			continue
		}
		i += size
	}
	dst = append(dst, s[start:]...)
	return append(dst, '"')
}

var errSyntax = errors.New("invalid JSON")

const valueChunkSize = 128

// commonKeys interns frequent LLM/SSE object keys so unescaped key scans do
// not allocate a new Go string for every repeated field name.
var commonKeys = map[string]string{
	"role": "role", "content": "content", "type": "type", "text": "text", "id": "id", "name": "name",
	"input": "input", "output": "output", "model": "model", "messages": "messages", "system": "system",
	"tools": "tools", "tool_use_id": "tool_use_id", "tool_calls": "tool_calls", "function": "function",
	"arguments": "arguments", "index": "index", "output_index": "output_index", "content_index": "content_index",
	"item_id": "item_id", "delta": "delta", "choices": "choices", "candidates": "candidates", "parts": "parts",
	"thought": "thought", "finish_reason": "finish_reason", "finishReason": "finishReason", "stream": "stream",
	"max_tokens": "max_tokens", "cache_control": "cache_control", "description": "description",
	"properties": "properties", "required": "required", "data": "data", "source": "source",
	"media_type": "media_type", "mime_type": "mime_type", "mimeType": "mimeType", "signature": "signature",
	"thinking": "thinking", "reasoning": "reasoning", "summary": "summary", "prompt": "prompt",
	"instructions": "instructions", "request": "request", "contents": "contents", "functionCall": "functionCall",
	"functionResponse": "functionResponse", "args": "args", "response": "response", "status": "status",
	"object": "object", "usage": "usage", "partial_json": "partial_json", "call_id": "call_id",
	"encrypted_content": "encrypted_content", "thoughtSignature": "thoughtSignature", "thought_signature": "thought_signature",
	"systemInstruction": "systemInstruction", "system_instruction": "system_instruction", "metadata": "metadata",
	"temperature": "temperature", "top_p": "top_p", "stop_reason": "stop_reason", "event": "event",
	"file_data": "file_data", "image_url": "image_url", "url": "url", "project": "project",
	"tool_choice": "tool_choice", "generationConfig": "generationConfig", "generation_config": "generation_config",
	"safetySettings": "safetySettings", "safety_settings": "safety_settings", "stream_options": "stream_options",
}

type parser struct {
	src      []byte
	pos      int
	chunkCap int
	chunks   [][]Value
	chunk    []Value
}

func (p *parser) alloc(v Value) *Value {
	if len(p.chunk) == cap(p.chunk) {
		capHint := p.chunkCap
		if capHint == 0 {
			capHint = 8
		}
		p.chunk = make([]Value, 0, capHint)
		p.chunks = append(p.chunks, p.chunk)
		if p.chunkCap < valueChunkSize {
			p.chunkCap = min(capHint*2, valueChunkSize)
		}
	}
	n := len(p.chunk)
	p.chunk = p.chunk[:n+1]
	p.chunk[n] = v
	return &p.chunk[n]
}

func (p *parser) fail(what string) error {
	return fmt.Errorf("%w: %s at byte %d", errSyntax, what, p.pos)
}

func (p *parser) space() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) value(depth int) (*Value, error) {
	if p.pos >= len(p.src) {
		return nil, p.fail("unexpected end")
	}
	switch c := p.src[p.pos]; {
	case c == '{':
		return p.object(depth + 1)
	case c == '[':
		return p.array(depth + 1)
	case c == '"':
		return p.string()
	case c == 't':
		return p.literal("true", Bool)
	case c == 'f':
		return p.literal("false", Bool)
	case c == 'n':
		return p.literal("null", Null)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		return nil, p.fail("unexpected character")
	}
}

func (p *parser) literal(word string, kind Kind) (*Value, error) {
	start := p.pos
	if len(p.src)-p.pos < len(word) || string(p.src[p.pos:p.pos+len(word)]) != word {
		return nil, p.fail("bad literal")
	}
	p.pos += len(word)
	return p.alloc(Value{Kind: kind, Start: start, End: p.pos}), nil
}

func (p *parser) digits() int {
	n := 0
	for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
		p.pos++
		n++
	}
	return n
}

func (p *parser) number() (*Value, error) {
	start := p.pos
	if p.src[p.pos] == '-' {
		p.pos++
	}
	switch {
	case p.pos < len(p.src) && p.src[p.pos] == '0':
		p.pos++
	case p.digits() == 0:
		return nil, p.fail("bad number")
	}
	if p.pos < len(p.src) && p.src[p.pos] == '.' {
		p.pos++
		if p.digits() == 0 {
			return nil, p.fail("bad fraction")
		}
	}
	if p.pos < len(p.src) && (p.src[p.pos] == 'e' || p.src[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.src) && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
			p.pos++
		}
		if p.digits() == 0 {
			return nil, p.fail("bad exponent")
		}
	}
	return p.alloc(Value{Kind: Number, Start: start, End: p.pos}), nil
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func (p *parser) scanString() (start, end int, escaped bool, err error) {
	start = p.pos
	p.pos++
	for p.pos < len(p.src) {
		for p.pos+8 <= len(p.src) {
			w := binary.LittleEndian.Uint64(p.src[p.pos:])
			q := w ^ 0x2222222222222222
			s := w ^ 0x5c5c5c5c5c5c5c5c
			if (w&0x8080808080808080)|((w-0x2020202020202020)&^w&0x8080808080808080)|((q-0x0101010101010101)&^q&0x8080808080808080)|((s-0x0101010101010101)&^s&0x8080808080808080) == 0 {
				p.pos += 8
				continue
			}
			break
		}
		if p.pos >= len(p.src) {
			break
		}
		c := p.src[p.pos]
		switch {
		case c == '"':
			p.pos++
			return start, p.pos, escaped, nil
		case c == '\\':
			escaped = true
			p.pos++
			if p.pos >= len(p.src) {
				return 0, 0, false, p.fail("unterminated escape")
			}
			switch p.src[p.pos] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				p.pos++
			case 'u':
				if len(p.src)-p.pos < 5 || !isHex(p.src[p.pos+1]) || !isHex(p.src[p.pos+2]) || !isHex(p.src[p.pos+3]) || !isHex(p.src[p.pos+4]) {
					return 0, 0, false, p.fail("bad unicode escape")
				}
				p.pos += 5
			default:
				return 0, 0, false, p.fail("bad escape")
			}
		case c < 0x20:
			return 0, 0, false, p.fail("control character in string")
		default:
			p.pos++
		}
	}
	return 0, 0, false, p.fail("unterminated string")
}

func (p *parser) string() (*Value, error) {
	start, end, escaped, err := p.scanString()
	if err != nil {
		return nil, err
	}
	return p.alloc(Value{Kind: String, Start: start, End: end, escaped: escaped}), nil
}

func (p *parser) array(depth int) (*Value, error) {
	if depth > maxDepth {
		return nil, p.fail("nested too deep")
	}
	v := p.alloc(Value{Kind: Array, Start: p.pos})
	p.pos++
	p.space()
	if p.pos < len(p.src) && p.src[p.pos] == ']' {
		p.pos++
		v.End = p.pos
		return v, nil
	}
	for {
		p.space()
		item, err := p.value(depth)
		if err != nil {
			return nil, err
		}
		v.Items = append(v.Items, item)
		p.space()
		if p.pos >= len(p.src) {
			return nil, p.fail("unterminated array")
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			v.End = p.pos
			return v, nil
		default:
			return nil, p.fail("expected , or ]")
		}
	}
}

func (p *parser) object(depth int) (*Value, error) {
	if depth > maxDepth {
		return nil, p.fail("nested too deep")
	}
	v := p.alloc(Value{Kind: Object, Start: p.pos})
	p.pos++
	p.space()
	if p.pos < len(p.src) && p.src[p.pos] == '}' {
		p.pos++
		v.End = p.pos
		return v, nil
	}
	for {
		p.space()
		if p.pos >= len(p.src) || p.src[p.pos] != '"' {
			return nil, p.fail("expected key")
		}
		keyStart, keyEnd, keyEscaped, err := p.scanString()
		if err != nil {
			return nil, err
		}
		var key string
		if !keyEscaped {
			raw := p.src[keyStart+1 : keyEnd-1]
			if k, ok := commonKeys[string(raw)]; ok {
				key = k
			} else {
				key = string(raw)
			}
		} else {
			var ok bool
			key, ok = UnescapeString(p.src[keyStart:keyEnd])
			if !ok {
				return nil, p.fail("bad key")
			}
		}
		p.space()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return nil, p.fail("expected :")
		}
		p.pos++
		p.space()
		member, err := p.value(depth)
		if err != nil {
			return nil, err
		}
		v.Members = append(v.Members, Member{Key: key, Value: member})
		p.space()
		if p.pos >= len(p.src) {
			return nil, p.fail("unterminated object")
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			v.End = p.pos
			return v, nil
		default:
			return nil, p.fail("expected , or }")
		}
	}
}
