package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"github.com/GarlandQian/cpa-plugin-veil/internal/jsontree"
	"github.com/GarlandQian/cpa-plugin-veil/internal/vault"
)

const abiMaxDepth = 10000

type abiSyntaxError struct {
	msg    string
	offset int64
}

func (e abiSyntaxError) Error() string {
	return fmt.Sprintf("abi json: %s at byte %d", e.msg, e.offset)
}

func (e abiSyntaxError) Unwrap() error {
	return &json.SyntaxError{Offset: e.offset}
}

// decodeResponseCall decodes an abiResponseInterceptRequest in a single pass
// over the outer JSON object, skipping any large fields Veil does not read
// (such as OriginalRequest or RequestBody) and deriving the Caller scope
// directly from RequestHeaders without allocating an http.Header map.
func decodeResponseCall(src []byte) (abiResponseInterceptRequest, error) {
	var out abiResponseInterceptRequest
	d := &abiJSONDecoder{src: src}
	if err := d.decodeObject(func(key string) error {
		switch {
		case strings.EqualFold(key, "RequestID"):
			v, ok, err := d.readStringOrNull("RequestID")
			if err != nil {
				return err
			}
			if ok {
				out.RequestID = v
			}
		case strings.EqualFold(key, "RequestHeaders"):
			scope, err := d.readHeaderScope("RequestHeaders")
			if err != nil {
				return err
			}
			out.scope = scope
			out.hasScope = true
		case strings.EqualFold(key, "ResponseHeaders"):
			ct, err := d.readResponseContentType()
			if err != nil {
				return err
			}
			if ct != "" {
				out.ResponseContentType = ct
			}
		case strings.EqualFold(key, "CallerScope"):
			if v, ok, err := d.readOptionalString(); err != nil {
				return err
			} else if ok {
				out.CallerScope = v
			}
		case strings.EqualFold(key, "Metadata"):
			if cs, err := d.readMetadataCallerScope(); err != nil {
				return err
			} else if cs != "" && out.CallerScope == "" {
				out.CallerScope = cs
			}
		case strings.EqualFold(key, "Body"):
			b, _, err := d.readBytes("Body")
			if err != nil {
				return err
			}
			out.Body = b
		case key == "host_callback_id" || strings.EqualFold(key, "HostCallbackID"):
			v, ok, err := d.readStringOrNull(key)
			if err != nil {
				return err
			}
			if ok {
				out.HostCallbackID = v
			}
		default:
			return d.skipValue(0)
		}
		return nil
	}); err != nil {
		return abiResponseInterceptRequest{}, err
	}
	return out, nil
}

// decodeStreamChunkCall decodes an abiStreamChunkInterceptRequest in a single
// pass over the outer JSON object, skipping large unread history fields with
// zero allocations and deriving the Caller scope directly from RequestHeaders.
func decodeStreamChunkCall(src []byte) (abiStreamChunkInterceptRequest, error) {
	var out abiStreamChunkInterceptRequest
	d := &abiJSONDecoder{src: src}
	if err := d.decodeObject(func(key string) error {
		switch {
		case strings.EqualFold(key, "RequestID"):
			v, ok, err := d.readStringOrNull("RequestID")
			if err != nil {
				return err
			}
			if ok {
				out.RequestID = v
			}
		case strings.EqualFold(key, "RequestHeaders"):
			scope, err := d.readHeaderScope("RequestHeaders")
			if err != nil {
				return err
			}
			out.scope = scope
			out.hasScope = true
		case strings.EqualFold(key, "ResponseHeaders"):
			ct, err := d.readResponseContentType()
			if err != nil {
				return err
			}
			if ct != "" {
				out.ResponseContentType = ct
			}
		case strings.EqualFold(key, "CallerScope"):
			if v, ok, err := d.readOptionalString(); err != nil {
				return err
			} else if ok {
				out.CallerScope = v
			}
		case strings.EqualFold(key, "Metadata"):
			if cs, err := d.readMetadataCallerScope(); err != nil {
				return err
			} else if cs != "" && out.CallerScope == "" {
				out.CallerScope = cs
			}
		case strings.EqualFold(key, "Body"):
			b, _, err := d.readBytes("Body")
			if err != nil {
				return err
			}
			out.Body = b
		case strings.EqualFold(key, "ChunkIndex"):
			n, ok, err := d.readInt("ChunkIndex")
			if err != nil {
				return err
			}
			if ok {
				out.ChunkIndex = n
			}
		case key == "host_callback_id" || strings.EqualFold(key, "HostCallbackID"):
			v, ok, err := d.readStringOrNull(key)
			if err != nil {
				return err
			}
			if ok {
				out.HostCallbackID = v
			}
		default:
			return d.skipValue(0)
		}
		return nil
	}); err != nil {
		return abiStreamChunkInterceptRequest{}, err
	}
	return out, nil
}

type abiJSONDecoder struct {
	src []byte
	pos int
}

func (d *abiJSONDecoder) space() {
	for d.pos < len(d.src) {
		switch d.src[d.pos] {
		case ' ', '\t', '\n', '\r':
			d.pos++
		default:
			return
		}
	}
}

func (d *abiJSONDecoder) syntaxError(msg string) error {
	return abiSyntaxError{msg: msg, offset: int64(d.pos + 1)}
}

func (d *abiJSONDecoder) typeError(field, got string, t reflect.Type) error {
	return &json.UnmarshalTypeError{Value: got, Type: t, Offset: int64(d.pos), Field: field}
}

func (d *abiJSONDecoder) decodeObject(onMember func(key string) error) error {
	d.space()
	if d.pos >= len(d.src) {
		return d.syntaxError("unexpected end of JSON input")
	}
	if d.src[d.pos] == 'n' {
		if err := d.consumeNull(); err != nil {
			return err
		}
		d.space()
		if d.pos != len(d.src) {
			return d.syntaxError("trailing data")
		}
		return nil
	}
	if d.src[d.pos] != '{' {
		return d.syntaxError("expected object")
	}
	d.pos++
	d.space()
	if d.pos < len(d.src) && d.src[d.pos] == '}' {
		d.pos++
		d.space()
		if d.pos != len(d.src) {
			return d.syntaxError("trailing data")
		}
		return nil
	}
	for {
		d.space()
		if d.pos >= len(d.src) || d.src[d.pos] != '"' {
			return d.syntaxError("expected key")
		}
		key, err := d.readStringLiteral()
		if err != nil {
			return err
		}
		d.space()
		if d.pos >= len(d.src) || d.src[d.pos] != ':' {
			return d.syntaxError("expected :")
		}
		d.pos++
		d.space()
		if err := onMember(key); err != nil {
			return err
		}
		d.space()
		if d.pos >= len(d.src) {
			return d.syntaxError("unterminated object")
		}
		switch d.src[d.pos] {
		case ',':
			d.pos++
		case '}':
			d.pos++
			d.space()
			if d.pos != len(d.src) {
				return d.syntaxError("trailing data")
			}
			return nil
		default:
			return d.syntaxError("expected , or }")
		}
	}
}

func (d *abiJSONDecoder) consumeNull() error {
	if len(d.src)-d.pos < 4 || string(d.src[d.pos:d.pos+4]) != "null" {
		return d.syntaxError("bad literal")
	}
	d.pos += 4
	return nil
}

func (d *abiJSONDecoder) scanStringBounds() (start, end int, escaped bool, err error) {
	start = d.pos
	d.pos++
	for d.pos < len(d.src) {
		for d.pos+8 <= len(d.src) {
			w := binary.LittleEndian.Uint64(d.src[d.pos:])
			q := w ^ 0x2222222222222222
			s := w ^ 0x5c5c5c5c5c5c5c5c
			if (w&0x8080808080808080)|((w-0x2020202020202020)&^w&0x8080808080808080)|((q-0x0101010101010101)&^q&0x8080808080808080)|((s-0x0101010101010101)&^s&0x8080808080808080) == 0 {
				d.pos += 8
				continue
			}
			break
		}
		if d.pos >= len(d.src) {
			break
		}
		c := d.src[d.pos]
		switch {
		case c == '"':
			d.pos++
			return start, d.pos, escaped, nil
		case c == '\\':
			escaped = true
			d.pos++
			if d.pos >= len(d.src) {
				return 0, 0, false, d.syntaxError("unterminated escape")
			}
			switch d.src[d.pos] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				d.pos++
			case 'u':
				if len(d.src)-d.pos < 5 || !abiIsHex(d.src[d.pos+1]) || !abiIsHex(d.src[d.pos+2]) || !abiIsHex(d.src[d.pos+3]) || !abiIsHex(d.src[d.pos+4]) {
					return 0, 0, false, d.syntaxError("bad unicode escape")
				}
				d.pos += 5
			default:
				return 0, 0, false, d.syntaxError("bad escape")
			}
		case c < 0x20:
			return 0, 0, false, d.syntaxError("control character in string")
		default:
			d.pos++
		}
	}
	return 0, 0, false, d.syntaxError("unterminated string")
}

func abiIsHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func (d *abiJSONDecoder) readStringLiteral() (string, error) {
	start, end, escaped, err := d.scanStringBounds()
	if err != nil {
		return "", err
	}
	if !escaped {
		return string(d.src[start+1 : end-1]), nil
	}
	s, ok := jsontree.UnescapeString(d.src[start:end])
	if !ok {
		return "", d.syntaxError("bad string escape")
	}
	return s, nil
}

var (
	typeString = reflect.TypeOf("")
	typeInt    = reflect.TypeOf(0)
	typeBytes  = reflect.TypeOf([]byte(nil))
	typeHeader = reflect.TypeOf(http.Header(nil))
)

func (d *abiJSONDecoder) readStringOrNull(field string) (string, bool, error) {
	if d.pos >= len(d.src) {
		return "", false, d.syntaxError("unexpected end")
	}
	switch d.src[d.pos] {
	case '"':
		s, err := d.readStringLiteral()
		return s, true, err
	case 'n':
		return "", false, d.consumeNull()
	default:
		got := d.peekKind()
		if err := d.skipValue(0); err != nil {
			return "", false, err
		}
		return "", false, d.typeError(field, got, typeString)
	}
}

func (d *abiJSONDecoder) readInt(field string) (int, bool, error) {
	if d.pos >= len(d.src) {
		return 0, false, d.syntaxError("unexpected end")
	}
	if d.src[d.pos] == 'n' {
		return 0, false, d.consumeNull()
	}
	if d.src[d.pos] != '-' && (d.src[d.pos] < '0' || d.src[d.pos] > '9') {
		got := d.peekKind()
		if err := d.skipValue(0); err != nil {
			return 0, false, err
		}
		return 0, false, d.typeError(field, got, typeInt)
	}
	start := d.pos
	if err := d.skipNumber(); err != nil {
		return 0, false, err
	}
	n, err := strconv.Atoi(string(d.src[start:d.pos]))
	if err != nil {
		return 0, false, d.typeError(field, "number", typeInt)
	}
	return n, true, nil
}

func (d *abiJSONDecoder) readBytes(field string) ([]byte, bool, error) {
	if d.pos >= len(d.src) {
		return nil, false, d.syntaxError("unexpected end")
	}
	if d.src[d.pos] == 'n' {
		return nil, false, d.consumeNull()
	}
	if d.src[d.pos] != '"' {
		got := d.peekKind()
		if err := d.skipValue(0); err != nil {
			return nil, false, err
		}
		return nil, false, d.typeError(field, got, typeBytes)
	}
	start, end, escaped, err := d.scanStringBounds()
	if err != nil {
		return nil, false, err
	}
	if !escaped {
		raw := d.src[start+1 : end-1]
		if len(raw) == 0 {
			return []byte{}, true, nil
		}
		out := make([]byte, base64.StdEncoding.DecodedLen(len(raw)))
		n, err := base64.StdEncoding.Decode(out, raw)
		if err != nil {
			return nil, false, err
		}
		return out[:n], true, nil
	}
	var out []byte
	if err := json.Unmarshal(d.src[start:end], &out); err != nil {
		return nil, false, err
	}
	return out, true, nil
}

var commonHeaderKeys = map[string]string{
	"Authorization":   "Authorization",
	"authorization":   "Authorization",
	"X-Api-Key":       "X-Api-Key",
	"x-api-key":       "X-Api-Key",
	"X-Goog-Api-Key":  "X-Goog-Api-Key",
	"x-goog-api-key":  "X-Goog-Api-Key",
	"Content-Type":    "Content-Type",
	"content-type":    "Content-Type",
	"User-Agent":      "User-Agent",
	"user-agent":      "User-Agent",
	"Accept":          "Accept",
	"accept":          "Accept",
	"Accept-Encoding": "Accept-Encoding",
	"accept-encoding": "Accept-Encoding",
}

func (d *abiJSONDecoder) readHeader(field string) (http.Header, error) {
	if d.pos >= len(d.src) {
		return nil, d.syntaxError("unexpected end")
	}
	if d.src[d.pos] == 'n' {
		return nil, d.consumeNull()
	}
	if d.src[d.pos] != '{' {
		got := d.peekKind()
		if err := d.skipValue(0); err != nil {
			return nil, err
		}
		return nil, d.typeError(field, got, typeHeader)
	}
	d.pos++
	d.space()
	h := make(http.Header)
	if d.pos < len(d.src) && d.src[d.pos] == '}' {
		d.pos++
		return h, nil
	}
	for {
		d.space()
		if d.pos >= len(d.src) || d.src[d.pos] != '"' {
			return nil, d.syntaxError("expected header key")
		}
		start, end, escaped, err := d.scanStringBounds()
		if err != nil {
			return nil, err
		}
		var k string
		if !escaped {
			raw := d.src[start+1 : end-1]
			if interned, ok := commonHeaderKeys[string(raw)]; ok {
				k = interned
			} else {
				k = http.CanonicalHeaderKey(string(raw))
			}
		} else {
			var ok bool
			k, ok = jsontree.UnescapeString(d.src[start:end])
			if !ok {
				return nil, d.syntaxError("bad string escape")
			}
			k = http.CanonicalHeaderKey(k)
		}
		d.space()
		if d.pos >= len(d.src) || d.src[d.pos] != ':' {
			return nil, d.syntaxError("expected :")
		}
		d.pos++
		d.space()
		vals, err := d.readStringSlice(field + "." + k)
		if err != nil {
			return nil, err
		}
		h[k] = vals
		d.space()
		if d.pos >= len(d.src) {
			return nil, d.syntaxError("unterminated object")
		}
		switch d.src[d.pos] {
		case ',':
			d.pos++
		case '}':
			d.pos++
			return h, nil
		default:
			return nil, d.syntaxError("expected , or }")
		}
	}
}

// readHeaderScope validates a JSON HTTP header object and computes its Caller
// scope directly without allocating an http.Header map or []string slices.
func (d *abiJSONDecoder) readHeaderScope(field string) (string, error) {
	if d.pos >= len(d.src) {
		return "", d.syntaxError("unexpected end")
	}
	if d.src[d.pos] == 'n' {
		return vault.DefaultScope, d.consumeNull()
	}
	if d.src[d.pos] != '{' {
		got := d.peekKind()
		if err := d.skipValue(0); err != nil {
			return "", err
		}
		return "", d.typeError(field, got, typeHeader)
	}
	d.pos++
	d.space()
	if d.pos < len(d.src) && d.src[d.pos] == '}' {
		d.pos++
		return vault.DefaultScope, nil
	}
	var auth, xAPIKey, xGoogAPIKey string
	for {
		d.space()
		if d.pos >= len(d.src) || d.src[d.pos] != '"' {
			return "", d.syntaxError("expected header key")
		}
		start, end, escaped, err := d.scanStringBounds()
		if err != nil {
			return "", err
		}
		var slot int // 1=auth, 2=x-api-key, 3=x-goog-api-key
		var keyName string
		if !escaped {
			raw := string(d.src[start+1 : end-1])
			switch {
			case strings.EqualFold(raw, "Authorization"):
				slot = 1
			case strings.EqualFold(raw, "X-Api-Key"):
				slot = 2
			case strings.EqualFold(raw, "X-Goog-Api-Key"):
				slot = 3
			}
			if slot != 0 {
				keyName = raw
			}
		} else {
			var ok bool
			k, ok := jsontree.UnescapeString(d.src[start:end])
			if !ok {
				return "", d.syntaxError("bad string escape")
			}
			switch {
			case strings.EqualFold(k, "Authorization"):
				slot = 1
			case strings.EqualFold(k, "X-Api-Key"):
				slot = 2
			case strings.EqualFold(k, "X-Goog-Api-Key"):
				slot = 3
			}
			keyName = k
		}
		d.space()
		if d.pos >= len(d.src) || d.src[d.pos] != ':' {
			return "", d.syntaxError("expected :")
		}
		d.pos++
		d.space()
		first, hasFirst, err := d.readFirstHeaderValue(field, keyName, slot != 0)
		if err != nil {
			return "", err
		}
		if hasFirst {
			switch slot {
			case 1:
				auth = first
			case 2:
				xAPIKey = first
			case 3:
				xGoogAPIKey = first
			}
		}
		d.space()
		if d.pos >= len(d.src) {
			return "", d.syntaxError("unterminated object")
		}
		switch d.src[d.pos] {
		case ',':
			d.pos++
		case '}':
			d.pos++
			return vault.ScopeFromValues(auth, xAPIKey, xGoogAPIKey), nil
		default:
			return "", d.syntaxError("expected , or }")
		}
	}
}

func (d *abiJSONDecoder) readFirstHeaderValue(parentField, keyName string, capture bool) (string, bool, error) {
	if d.pos >= len(d.src) {
		return "", false, d.syntaxError("unexpected end")
	}
	if d.src[d.pos] == 'n' {
		return "", false, d.consumeNull()
	}
	if d.src[d.pos] != '[' {
		got := d.peekKind()
		if err := d.skipValue(0); err != nil {
			return "", false, err
		}
		errField := parentField
		if keyName != "" {
			errField = parentField + "." + keyName
		}
		return "", false, d.typeError(errField, got, reflect.TypeOf([]string(nil)))
	}
	d.pos++
	d.space()
	if d.pos < len(d.src) && d.src[d.pos] == ']' {
		d.pos++
		return "", false, nil
	}
	var first string
	var hasFirst bool
	idx := 0
	for {
		d.space()
		if capture && idx == 0 {
			errField := parentField + "." + keyName
			s, ok, err := d.readStringOrNull(errField)
			if err != nil {
				return "", false, err
			}
			if ok {
				first = s
			}
			hasFirst = true
		} else {
			if d.pos >= len(d.src) {
				return "", false, d.syntaxError("unexpected end")
			}
			switch d.src[d.pos] {
			case '"':
				if _, _, _, err := d.scanStringBounds(); err != nil {
					return "", false, err
				}
			case 'n':
				if err := d.consumeNull(); err != nil {
					return "", false, err
				}
			default:
				got := d.peekKind()
				if err := d.skipValue(0); err != nil {
					return "", false, err
				}
				return "", false, d.typeError(parentField, got, typeString)
			}
		}
		idx++
		d.space()
		if d.pos >= len(d.src) {
			return "", false, d.syntaxError("unterminated array")
		}
		switch d.src[d.pos] {
		case ',':
			d.pos++
		case ']':
			d.pos++
			return first, hasFirst, nil
		default:
			return "", false, d.syntaxError("expected , or ]")
		}
	}
}

func (d *abiJSONDecoder) readStringSlice(field string) ([]string, error) {
	if d.pos >= len(d.src) {
		return nil, d.syntaxError("unexpected end")
	}
	if d.src[d.pos] == 'n' {
		return nil, d.consumeNull()
	}
	if d.src[d.pos] != '[' {
		got := d.peekKind()
		if err := d.skipValue(0); err != nil {
			return nil, err
		}
		return nil, d.typeError(field, got, reflect.TypeOf([]string(nil)))
	}
	d.pos++
	d.space()
	if d.pos < len(d.src) && d.src[d.pos] == ']' {
		d.pos++
		return []string{}, nil
	}
	var out []string
	for {
		d.space()
		s, ok, err := d.readStringOrNull(field)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, s)
		} else {
			out = append(out, "")
		}
		d.space()
		if d.pos >= len(d.src) {
			return nil, d.syntaxError("unterminated array")
		}
		switch d.src[d.pos] {
		case ',':
			d.pos++
		case ']':
			d.pos++
			return out, nil
		default:
			return nil, d.syntaxError("expected , or ]")
		}
	}
}

func (d *abiJSONDecoder) peekKind() string {
	if d.pos >= len(d.src) {
		return "EOF"
	}
	switch d.src[d.pos] {
	case '{':
		return "object"
	case '[':
		return "array"
	case '"':
		return "string"
	case 't', 'f':
		return "bool"
	case 'n':
		return "null"
	default:
		return "number"
	}
}

func (d *abiJSONDecoder) skipValue(depth int) error {
	if d.pos >= len(d.src) {
		return d.syntaxError("unexpected end")
	}
	switch c := d.src[d.pos]; {
	case c == '{':
		if depth+1 > abiMaxDepth {
			return d.syntaxError("nested too deep")
		}
		d.pos++
		d.space()
		if d.pos < len(d.src) && d.src[d.pos] == '}' {
			d.pos++
			return nil
		}
		for {
			d.space()
			if d.pos >= len(d.src) || d.src[d.pos] != '"' {
				return d.syntaxError("expected key")
			}
			if _, _, _, err := d.scanStringBounds(); err != nil {
				return err
			}
			d.space()
			if d.pos >= len(d.src) || d.src[d.pos] != ':' {
				return d.syntaxError("expected :")
			}
			d.pos++
			d.space()
			if err := d.skipValue(depth + 1); err != nil {
				return err
			}
			d.space()
			if d.pos >= len(d.src) {
				return d.syntaxError("unterminated object")
			}
			switch d.src[d.pos] {
			case ',':
				d.pos++
			case '}':
				d.pos++
				return nil
			default:
				return d.syntaxError("expected , or }")
			}
		}
	case c == '[':
		if depth+1 > abiMaxDepth {
			return d.syntaxError("nested too deep")
		}
		d.pos++
		d.space()
		if d.pos < len(d.src) && d.src[d.pos] == ']' {
			d.pos++
			return nil
		}
		for {
			d.space()
			if err := d.skipValue(depth + 1); err != nil {
				return err
			}
			d.space()
			if d.pos >= len(d.src) {
				return d.syntaxError("unterminated array")
			}
			switch d.src[d.pos] {
			case ',':
				d.pos++
			case ']':
				d.pos++
				return nil
			default:
				return d.syntaxError("expected , or ]")
			}
		}
	case c == '"':
		_, _, _, err := d.scanStringBounds()
		return err
	case c == 't':
		return d.consumeLiteral("true")
	case c == 'f':
		return d.consumeLiteral("false")
	case c == 'n':
		return d.consumeNull()
	case c == '-' || (c >= '0' && c <= '9'):
		return d.skipNumber()
	default:
		return d.syntaxError("unexpected character")
	}
}

func (d *abiJSONDecoder) consumeLiteral(word string) error {
	if len(d.src)-d.pos < len(word) || string(d.src[d.pos:d.pos+len(word)]) != word {
		return d.syntaxError("bad literal")
	}
	d.pos += len(word)
	return nil
}

func (d *abiJSONDecoder) skipNumber() error {
	if d.src[d.pos] == '-' {
		d.pos++
	}
	digits := func() int {
		n := 0
		for d.pos < len(d.src) && d.src[d.pos] >= '0' && d.src[d.pos] <= '9' {
			d.pos++
			n++
		}
		return n
	}
	switch {
	case d.pos < len(d.src) && d.src[d.pos] == '0':
		d.pos++
	case digits() == 0:
		return d.syntaxError("bad number")
	}
	if d.pos < len(d.src) && d.src[d.pos] == '.' {
		d.pos++
		if digits() == 0 {
			return d.syntaxError("bad fraction")
		}
	}
	if d.pos < len(d.src) && (d.src[d.pos] == 'e' || d.src[d.pos] == 'E') {
		d.pos++
		if d.pos < len(d.src) && (d.src[d.pos] == '+' || d.src[d.pos] == '-') {
			d.pos++
		}
		if digits() == 0 {
			return d.syntaxError("bad exponent")
		}
	}
	return nil
}

// decodeRequestCall decodes an abiRequestInterceptRequest in a single pass and
// reports whether the Body field was present (even as null).
func decodeRequestCall(src []byte) (abiRequestInterceptRequest, bool, error) {
	var out abiRequestInterceptRequest
	var hasBody bool
	d := &abiJSONDecoder{src: src}
	if err := d.decodeObject(func(key string) error {
		switch {
		case strings.EqualFold(key, "RequestID"):
			v, ok, err := d.readStringOrNull("RequestID")
			if err != nil {
				return err
			}
			if ok {
				out.RequestID = v
			}
		case strings.EqualFold(key, "SourceFormat"):
			v, ok, err := d.readStringOrNull("SourceFormat")
			if err != nil {
				return err
			}
			if ok {
				out.SourceFormat = v
			}
		case strings.EqualFold(key, "Model"):
			v, ok, err := d.readStringOrNull("Model")
			if err != nil {
				return err
			}
			if ok {
				out.Model = v
			}
		case strings.EqualFold(key, "RequestedModel"):
			v, ok, err := d.readStringOrNull("RequestedModel")
			if err != nil {
				return err
			}
			if ok {
				out.RequestedModel = v
			}
		case strings.EqualFold(key, "Headers"):
			h, err := d.readHeader("Headers")
			if err != nil {
				return err
			}
			out.Headers = h
		case strings.EqualFold(key, "CallerScope"):
			if v, ok, err := d.readOptionalString(); err != nil {
				return err
			} else if ok {
				out.CallerScope = v
			}
		case strings.EqualFold(key, "Metadata"):
			if cs, err := d.readMetadataCallerScope(); err != nil {
				return err
			} else if cs != "" && out.CallerScope == "" {
				out.CallerScope = cs
			}
		case strings.EqualFold(key, "Body"):
			hasBody = true
			b, _, err := d.readBytes("Body")
			if err != nil {
				return err
			}
			out.Body = b
		case key == "host_callback_id" || strings.EqualFold(key, "HostCallbackID"):
			v, ok, err := d.readStringOrNull(key)
			if err != nil {
				return err
			}
			if ok {
				out.HostCallbackID = v
			}
		default:
			return d.skipValue(0)
		}
		return nil
	}); err != nil {
		return abiRequestInterceptRequest{}, false, err
	}
	return out, hasBody, nil
}

// readOptionalString reads a JSON string if present, or silently skips any
// other JSON value type so unexpected changes in optional fields never fail
// a hook call (ADR-0002).
func (d *abiJSONDecoder) readOptionalString() (string, bool, error) {
	if d.pos >= len(d.src) {
		return "", false, d.syntaxError("unexpected end")
	}
	if d.src[d.pos] == '"' {
		s, err := d.readStringLiteral()
		return s, true, err
	}
	return "", false, d.skipValue(0)
}

// readMetadataCallerScope tolerantly reads Metadata.caller_scope when Metadata
// is an object; any unexpected shape is skipped without error.
func (d *abiJSONDecoder) readMetadataCallerScope() (string, error) {
	if d.pos >= len(d.src) {
		return "", d.syntaxError("unexpected end")
	}
	if d.src[d.pos] != '{' {
		return "", d.skipValue(0)
	}
	d.pos++
	d.space()
	if d.pos < len(d.src) && d.src[d.pos] == '}' {
		d.pos++
		return "", nil
	}
	var cs string
	for {
		d.space()
		if d.pos >= len(d.src) || d.src[d.pos] != '"' {
			return "", d.syntaxError("expected key")
		}
		k, err := d.readStringLiteral()
		if err != nil {
			return "", err
		}
		d.space()
		if d.pos >= len(d.src) || d.src[d.pos] != ':' {
			return "", d.syntaxError("expected :")
		}
		d.pos++
		d.space()
		if k == "caller_scope" {
			v, ok, err := d.readOptionalString()
			if err != nil {
				return "", err
			}
			if ok {
				cs = v
			}
		} else if err := d.skipValue(0); err != nil {
			return "", err
		}
		d.space()
		if d.pos >= len(d.src) {
			return "", d.syntaxError("unterminated object")
		}
		switch d.src[d.pos] {
		case ',':
			d.pos++
		case '}':
			d.pos++
			return cs, nil
		default:
			return "", d.syntaxError("expected , or }")
		}
	}
}

// readResponseContentType tolerantly extracts the first Content-Type header
// value from ResponseHeaders without allocating an http.Header map.
func (d *abiJSONDecoder) readResponseContentType() (string, error) {
	if d.pos >= len(d.src) {
		return "", d.syntaxError("unexpected end")
	}
	if d.src[d.pos] != '{' {
		return "", d.skipValue(0)
	}
	d.pos++
	d.space()
	if d.pos < len(d.src) && d.src[d.pos] == '}' {
		d.pos++
		return "", nil
	}
	var ct string
	for {
		d.space()
		if d.pos >= len(d.src) || d.src[d.pos] != '"' {
			return "", d.syntaxError("expected header key")
		}
		k, err := d.readStringLiteral()
		if err != nil {
			return "", err
		}
		d.space()
		if d.pos >= len(d.src) || d.src[d.pos] != ':' {
			return "", d.syntaxError("expected :")
		}
		d.pos++
		d.space()
		if strings.EqualFold(k, "Content-Type") {
			if d.pos < len(d.src) && d.src[d.pos] == '[' {
				d.pos++
				d.space()
				if d.pos < len(d.src) && d.src[d.pos] == ']' {
					d.pos++
				} else {
					idx := 0
					for {
						d.space()
						if idx == 0 {
							v, ok, err := d.readOptionalString()
							if err != nil {
								return "", err
							}
							if ok {
								ct = v
							}
						} else if err := d.skipValue(0); err != nil {
							return "", err
						}
						idx++
						d.space()
						if d.pos >= len(d.src) {
							return "", d.syntaxError("unterminated array")
						}
						if d.src[d.pos] == ',' {
							d.pos++
							continue
						}
						if d.src[d.pos] == ']' {
							d.pos++
							break
						}
						return "", d.syntaxError("expected , or ]")
					}
				}
			} else if err := d.skipValue(0); err != nil {
				return "", err
			}
		} else if err := d.skipValue(0); err != nil {
			return "", err
		}
		d.space()
		if d.pos >= len(d.src) {
			return "", d.syntaxError("unterminated object")
		}
		switch d.src[d.pos] {
		case ',':
			d.pos++
		case '}':
			d.pos++
			return ct, nil
		default:
			return "", d.syntaxError("expected , or }")
		}
	}
}
