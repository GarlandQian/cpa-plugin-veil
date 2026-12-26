package vault

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"unsafe"
)

// DefaultScope is the Caller scope of requests whose client identity Veil
// cannot see, such as a Gemini client passing its key as ?key=, which never
// reaches a plugin.
const DefaultScope = ""

// ScopeOf returns the Caller scope of a request: a hash of the client's API
// key, taken from the first of Authorization: Bearer, x-api-key and
// x-goog-api-key that is set. The key itself is never kept.
func ScopeOf(headers http.Header) string {
	return ScopeFromValues(headers.Get("Authorization"), headers.Get("X-Api-Key"), headers.Get("X-Goog-Api-Key"))
}

// ScopeFromValues computes the Caller scope directly from the raw Authorization,
// X-Api-Key, and X-Goog-Api-Key header values without requiring an http.Header map.
func ScopeFromValues(auth, xAPIKey, xGoogAPIKey string) string {
	key := ""
	if auth = strings.TrimSpace(auth); auth != "" {
		if scheme, token, ok := strings.Cut(auth, " "); ok && strings.EqualFold(scheme, "Bearer") {
			key = strings.TrimSpace(token)
		}
	}
	if key == "" {
		key = strings.TrimSpace(xAPIKey)
	}
	if key == "" {
		key = strings.TrimSpace(xGoogAPIKey)
	}
	if key == "" {
		return DefaultScope
	}
	sum := sha256.Sum256(unsafe.Slice(unsafe.StringData(key), len(key)))
	var buf [sha256.Size * 2]byte
	hex.Encode(buf[:], sum[:])
	return string(buf[:])
}

// ResolveScope prefers the client API key hash from headers so existing
// placeholders and management aliases stay unchanged, falling back to the
// host-supplied CallerScope (for example Gemini ?key= requests whose API key
// plugins cannot see in headers).
func ResolveScope(headerScope, hostCallerScope string) string {
	if headerScope != DefaultScope {
		return headerScope
	}
	if cs := strings.TrimSpace(hostCallerScope); cs != "" {
		return "host:" + cs
	}
	return DefaultScope
}
