// Package fields finds the strings of a request or response that carry what
// people and tools wrote, as opposed to identifiers, protocol fields, binary
// data and signed reasoning. Masking and restoring walk the same fields.
package fields

import (
	"strconv"
	"strings"

	"github.com/GarlandQian/cpa-plugin-veil/internal/jsontree"
)

// mode is how a subtree of the document is walked.
type mode uint8

const (
	// conversation: every string is a Field except under keptKeys.
	conversation mode = iota
	// tool: a tool's own arguments or result, whose keys belong to the tool,
	// so every string is a Field whatever its key.
	tool
	// definition: request settings and tool definitions; only descriptions
	// are free text.
	definition
)

// keptKeys hold identifiers, signatures, binary data, names and protocol
// fields: rewriting them would break the request without hiding anything a
// person wrote.
var keptKeys = map[string]bool{
	"signature": true, "encrypted_content": true, "data": true, "file_data": true,
	"thoughtSignature": true, "thought_signature": true,
	"id": true, "prompt_cache_key": true, "cachedContent": true, "cached_content": true,
	"name": true, "namespace": true, "server_label": true, "server_name": true,
	"model": true, "type": true, "role": true, "object": true, "event": true, "status": true,
	"stop_reason": true, "finish_reason": true, "cache_control": true, "service_tier": true,
	"media_type": true, "mime_type": true, "mimeType": true, "url": true, "image_url": true,
	"file_uri": true, "fileUri": true, "audio_url": true, "video_url": true, "b64_json": true,
	"ciphertext": true, "encrypted_summary": true, "agent": true, "voice": true,
	"reasoning_effort": true, "effort": true,
}

// definitionKeys are top-level request fields that configure the model or
// define tools rather than carry the conversation.
var definitionKeys = map[string]bool{
	"tools": true, "tool_choice": true, "functions": true, "function_call": true,
	"toolConfig": true, "tool_config": true, "response_format": true, "text": true,
	"reasoning": true, "thinking": true, "include": true, "output_format": true, "output_config": true,
	"generationConfig": true, "generation_config": true, "safetySettings": true, "safety_settings": true,
	"stream_options": true, "client_metadata": true, "additional_tools": true, "tool_search_output": true,
	"mcp_servers": true, "modalities": true, "audio": true,
}

// toolUseTypes are the Claude content blocks whose input is a tool's
// arguments.
var toolUseTypes = map[string]bool{"tool_use": true, "server_tool_use": true, "mcp_tool_use": true}

// sealedTypes are reasoning blocks bound to a provider signature: Claude
// thinking and redacted thinking and their stream deltas, and OpenAI
// Responses reasoning items. Gemini marks its sealed parts with thought: true
// instead, and Responses streams reasoning in events typed response.reasoning*.
var sealedTypes = map[string]bool{
	"thinking": true, "redacted_thinking": true, "thinking_delta": true, "signature_delta": true,
	"reasoning": true,
}

func sealed(typ string) bool {
	return sealedTypes[typ] || strings.HasPrefix(typ, "response.reasoning")
}

// Field is one string to mask or restore. Path locates it by array position,
// for logs; Key is its object member key, or "" for an array element; Ctx
// locates it by the index a streamed element carries, such as an OpenAI tool
// call's index, so the same field of consecutive stream events has the same Ctx.
type Field struct {
	Doc   *jsontree.Doc
	Value *jsontree.Value
	Text  string
	Path  string
	Key   string
	Ctx   string
}

// Nested is a string holding JSON, such as OpenAI's tool call arguments,
// whose own strings are Fields of Inner.
type Nested struct {
	Outer *jsontree.Doc
	Value *jsontree.Value
	Inner *jsontree.Doc
}

// Set is the Fields of a document and the JSON strings nested in it.
type Set struct {
	Fields []*Field
	Nested []*Nested
}

// Walk finds the Fields of doc, whose root is an object, in document order.
func Walk(doc *jsontree.Doc) *Set {
	return walk(doc, false)
}

// WalkStream finds the Fields of doc as Walk does, also computing Ctx for
// matching consecutive stream events.
func WalkStream(doc *jsontree.Doc) *Set {
	return walk(doc, true)
}

func walk(doc *jsontree.Doc, withCtx bool) *Set {
	var segBuf [16]pathSeg
	var scratchBuf [64]byte
	w := walker{
		withCtx: withCtx,
		segs:    segBuf[:0],
		scratch: scratchBuf[:0],
	}
	w.object(doc, doc.Root, "", conversation, true)
	return &Set{Fields: w.fields, Nested: w.nested}
}

// Commit writes every changed nested document back into its outer string,
// innermost first, since an argument string can sit inside another.
func (s *Set) Commit() {
	for i := len(s.Nested) - 1; i >= 0; i-- {
		n := s.Nested[i]
		if n.Inner.Changed() {
			n.Outer.SetString(n.Value, string(n.Inner.Bytes()))
		}
	}
}

type pathSeg struct {
	key      string
	index    int
	isElem   bool
	ctxIndex string
}

type walker struct {
	withCtx bool
	fields  []*Field
	nested  []*Nested
	segs    []pathSeg
	scratch []byte
}

func (w *walker) formatPath() string {
	b := w.scratch[:0]
	for _, s := range w.segs {
		if s.isElem {
			b = append(b, '[')
			b = strconv.AppendInt(b, int64(s.index), 10)
			b = append(b, ']')
			continue
		}
		if len(b) > 0 {
			b = append(b, '.')
		}
		b = append(b, s.key...)
	}
	w.scratch = b
	return string(b)
}

func (w *walker) formatCtx() string {
	b := w.scratch[:0]
	for _, s := range w.segs {
		if s.isElem {
			if s.ctxIndex != "" {
				b = append(b, '#')
				b = append(b, s.ctxIndex...)
			} else {
				b = append(b, '[')
				b = strconv.AppendInt(b, int64(s.index), 10)
				b = append(b, ']')
			}
			continue
		}
		if len(b) > 0 {
			b = append(b, '.')
		}
		b = append(b, s.key...)
	}
	w.scratch = b
	return string(b)
}

func (w *walker) value(doc *jsontree.Doc, v *jsontree.Value, key, memberKey string, m mode) {
	switch v.Kind {
	case jsontree.String:
		if m != definition {
			w.text(doc, v, memberKey)
		}
	case jsontree.Array:
		w.segs = append(w.segs, pathSeg{isElem: true})
		last := len(w.segs) - 1
		for i, item := range v.Items {
			w.segs[last].index = i
			if w.withCtx {
				if index := item.Get("index"); index != nil && index.Kind == jsontree.Number {
					w.segs[last].ctxIndex = doc.Raw(index)
				} else {
					w.segs[last].ctxIndex = ""
				}
			}
			w.value(doc, item, key, "", m)
		}
		w.segs = w.segs[:last]
	case jsontree.Object:
		w.object(doc, v, key, m, false)
	}
}

// object walks the members of o, which is the value of key in its parent.
// isRoot marks the request object itself, whose definitionKeys are settings.
func (w *walker) object(doc *jsontree.Doc, o *jsontree.Value, key string, m mode, isRoot bool) {
	typ, _ := doc.Text(o.Get("type"))
	if m == conversation && (sealed(typ) || doc.IsTrue(o.Get("thought"))) {
		return
	}
	w.segs = append(w.segs, pathSeg{})
	last := len(w.segs) - 1
	for _, member := range o.Members {
		k, v := member.Key, member.Value
		w.segs[last].key = k
		switch m {
		case definition:
			if k == "description" {
				if v.Kind == jsontree.String {
					w.text(doc, v, k)
				}
				continue
			}
			w.value(doc, v, k, k, definition)
		case tool:
			w.value(doc, v, k, k, tool)
		default:
			switch {
			case isRoot && definitionKeys[k] && (k != "text" && k != "audio" || v.Kind == jsontree.Object):
				w.value(doc, v, k, k, definition)
			case isRoot && k == "request" && v.Kind == jsontree.Object:
				// Gemini CLI wraps a Gemini request in a top-level request.
				w.object(doc, v, k, conversation, true)
			case k == "data" && typ == "text":
				// A Claude document with a plain-text source keeps its text
				// in data.
				w.value(doc, v, k, k, conversation)
			case kept(k):
			case k == "input" && toolUseTypes[typ],
				k == "args" && (key == "functionCall" || key == "function_call"),
				k == "response" && (key == "functionResponse" || key == "function_response"):
				w.value(doc, v, k, k, tool)
			case k == "arguments" && v.Kind == jsontree.String:
				w.arguments(doc, v, k)
			default:
				w.value(doc, v, k, k, conversation)
			}
		}
	}
	w.segs = w.segs[:last]
}

func kept(key string) bool {
	return keptKeys[key] || strings.HasSuffix(key, "_id") || strings.HasSuffix(key, "Id") || strings.HasSuffix(key, "_ids")
}

// arguments handles a tool call's arguments, which OpenAI sends as JSON
// inside a string: their strings are Fields one by one, so the result stays
// valid JSON. Arguments that are not JSON are one plain-text Field.
func (w *walker) arguments(doc *jsontree.Doc, v *jsontree.Value, memberKey string) {
	text, ok := doc.Text(v)
	if !ok {
		return
	}
	inner, err := jsontree.Parse([]byte(text))
	if err != nil || (inner.Root.Kind != jsontree.Object && inner.Root.Kind != jsontree.Array) {
		w.text(doc, v, memberKey)
		return
	}
	w.nested = append(w.nested, &Nested{Outer: doc, Value: v, Inner: inner})
	w.value(inner, inner.Root, "", memberKey, tool)
}

func (w *walker) text(doc *jsontree.Doc, v *jsontree.Value, memberKey string) {
	text, ok := doc.Text(v)
	if !ok || strings.HasPrefix(text, "data:") {
		return
	}
	var ctx string
	if w.withCtx {
		ctx = w.formatCtx()
	}
	w.fields = append(w.fields, &Field{Doc: doc, Value: v, Text: text, Path: w.formatPath(), Key: memberKey, Ctx: ctx})
}
