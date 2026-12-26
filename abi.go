package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct {
	void* ptr;
	size_t len;
} cliproxy_buffer;

typedef int (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);

typedef struct {
	uint32_t abi_version;
	void* host_ctx;
	cliproxy_host_call_fn call;
	cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;

typedef int (*cliproxy_plugin_call_fn)(char*, uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
typedef void (*cliproxy_plugin_shutdown_fn)(void);

typedef struct {
	uint32_t abi_version;
	cliproxy_plugin_call_fn call;
	cliproxy_plugin_free_fn free_buffer;
	cliproxy_plugin_shutdown_fn shutdown;
} cliproxy_plugin_api;

extern int VeilPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void VeilPluginFree(void*, size_t);
extern void VeilPluginShutdown(void);

static int veil_call_host(cliproxy_host_api* api, const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response) {
	return api->call(api->host_ctx, method, request, request_len, response);
}

static void veil_free_host_buffer(cliproxy_host_api* api, void* ptr, size_t len) {
	api->free_buffer(ptr, len);
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	wire "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi/v2"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
	log "github.com/sirupsen/logrus"
)

var veilABIState = struct {
	sync.RWMutex
	host      *C.cliproxy_host_api
	hostV2    atomic.Pointer[wire.HostClient]
	runtime   *pluginRuntime
	lifecycle sync.Mutex // serializes native init and shutdown
}{}

const maxCGoBytesLen = C.size_t(1<<31 - 1)

type abiEnvelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *abiError       `json:"error,omitempty"`
}

type abiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type abiLifecycleRequest struct {
	ConfigYAML []byte `json:"config_yaml"`
	PluginDir  string `json:"plugin_dir,omitempty"`
	// SchemaVersion is the Host's; one older than CPA v8 sends none.
	SchemaVersion uint32 `json:"schema_version,omitempty"`
}

// The hook calls hold only the fields Veil reads, not the SDK's types: one
// field that does not decode fails the whole call, and a request hook's call
// that fails is a Stopped request (ADR-0002). RequestID is the Host's name for
// one request, the same in every call about it.

type abiRequestInterceptRequest struct {
	RequestID      string
	SourceFormat   string
	Model          string
	RequestedModel string
	Headers        http.Header
	Body           []byte
	CallerScope    string
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// abiRequestInterceptResponse is a request hook's answer. Terminate keeps the
// request from the upstream and answers the client with the fields after it.
type abiRequestInterceptResponse struct {
	Body            []byte
	Terminate       bool        `json:",omitempty"`
	StatusCode      int         `json:",omitempty"`
	ResponseHeaders http.Header `json:",omitempty"`
	ResponseBody    []byte      `json:",omitempty"`
}

type abiResponseInterceptRequest struct {
	RequestID           string
	RequestHeaders      http.Header
	Body                []byte
	CallerScope         string
	ResponseContentType string
	HostCallbackID      string `json:"host_callback_id,omitempty"`
	scope               string
	hasScope            bool
}

type abiStreamChunkInterceptRequest struct {
	RequestID           string
	RequestHeaders      http.Header
	Body                []byte
	ChunkIndex          int
	CallerScope         string
	ResponseContentType string
	HostCallbackID      string `json:"host_callback_id,omitempty"`
	scope               string
	hasScope            bool
}

// abiRequestCompletion is the Host's word that it is done with a request,
// which it gives once for each request ID, after the last hook call about it.
type abiRequestCompletion struct {
	RequestID string
}

// methodRequestComplete is the call that carries it.
const methodRequestComplete = "request.complete"

type abiRegistration struct {
	SchemaVersion uint32             `json:"schema_version"`
	Metadata      pluginapi.Metadata `json:"metadata"`
	Capabilities  abiCapabilities    `json:"capabilities"`
}

type abiCapabilities struct {
	RequestInterceptor                       bool `json:"request_interceptor"`
	ResponseInterceptor                      bool `json:"response_interceptor"`
	ResponseInterceptorOmitRequestBodies     bool `json:"response_interceptor_omit_request_bodies,omitempty"`
	StreamChunkInterceptor                   bool `json:"response_stream_interceptor"`
	StreamChunkOmitRequestBodiesOnHeaderInit bool `json:"stream_chunk_omit_request_bodies_on_header_init,omitempty"`
	RequestLifecycle                         bool `json:"request_lifecycle_plugin"`
	ManagementAPI                            bool `json:"management_api"`
}

type abiHostLogRequest struct {
	HostCallbackID string         `json:"host_callback_id,omitempty"`
	Level          string         `json:"level"`
	Message        string         `json:"message"`
	Fields         map[string]any `json:"fields,omitempty"`
}

const (
	logLevelInfo  = "info"
	logLevelWarn  = "warn"
	logLevelError = "error"
)

type hostCallbackIDKey struct{}

func withHostCallbackID(ctx context.Context, id string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if id = strings.TrimSpace(id); id == "" {
		return ctx
	}
	return context.WithValue(ctx, hostCallbackIDKey{}, id)
}

func hostCallbackIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(hostCallbackIDKey{}).(string)
	return id
}

// pluginLog routes logs through host.log so they follow the host's log level,
// format and output and carry the request_id. The plugin's own logrus copy is
// a separate instance inside the shared library, so it is only a fallback for
// when no host is attached (tests, or a failed host call).
func pluginLog(ctx context.Context, level, message string, fields map[string]any) {
	if hostLog(hostCallbackIDFromContext(ctx), level, message, fields) {
		return
	}
	entry := log.WithFields(log.Fields(fields))
	switch level {
	case logLevelError:
		entry.Error(message)
	case logLevelWarn:
		entry.Warn(message)
	case logLevelInfo:
		entry.Info(message)
	default:
		entry.Debug(message)
	}
}

func hostLog(callbackID, level, message string, fields map[string]any) bool {
	if client := veilABIState.hostV2.Load(); client != nil {
		req := abiHostLogRequest{
			HostCallbackID: callbackID,
			Level:          level,
			Message:        message,
			Fields:         fields,
		}
		if err := client.Do(pluginabi.MethodHostLog, req, nil, false); err == nil {
			return true
		}
	}
	veilABIState.RLock()
	host := veilABIState.host
	veilABIState.RUnlock()
	if host == nil || host.call == nil {
		return false
	}
	raw, errMarshal := json.Marshal(abiHostLogRequest{
		HostCallbackID: callbackID,
		Level:          level,
		Message:        message,
		Fields:         fields,
	})
	if errMarshal != nil {
		return false
	}

	method := C.CString(pluginabi.MethodHostLog)
	defer C.free(unsafe.Pointer(method))
	request := C.CBytes(raw)
	defer C.free(request)

	var response C.cliproxy_buffer
	status := C.veil_call_host(host, method, (*C.uint8_t)(request), C.size_t(len(raw)), &response)
	if response.ptr != nil && host.free_buffer != nil {
		defer C.veil_free_host_buffer(host, response.ptr, response.len)
	}
	if status != 0 {
		return false
	}
	if response.ptr == nil || response.len == 0 || response.len > maxCGoBytesLen {
		return true
	}
	var envelope abiEnvelope
	if errDecode := json.Unmarshal(C.GoBytes(response.ptr, C.int(response.len)), &envelope); errDecode != nil {
		return false
	}
	return envelope.OK
}

func main() {}

func inferPluginDir() string {
	sharedObjectPath := sharedLibraryPath()
	if sharedObjectPath == "" {
		return ""
	}
	return filepath.Dir(sharedObjectPath)
}

//export cliproxy_plugin_init
func cliproxy_plugin_init(host *C.cliproxy_host_api, plugin *C.cliproxy_plugin_api) C.int {
	if host == nil || plugin == nil {
		return 1
	}
	veilABIState.lifecycle.Lock()
	defer veilABIState.lifecycle.Unlock()
	veilABIState.RLock()
	previous := veilABIState.runtime
	veilABIState.RUnlock()
	if previous != nil {
		previous.close()
	}
	veilABIState.Lock()
	veilABIState.host = host
	veilABIState.hostV2.Store(nil)
	veilABIState.runtime = &pluginRuntime{abiVersion: 1}
	veilABIState.Unlock()

	plugin.abi_version = C.uint32_t(pluginabi.ABIVersion)
	plugin.call = C.cliproxy_plugin_call_fn(C.VeilPluginCall)
	plugin.free_buffer = C.cliproxy_plugin_free_fn(C.VeilPluginFree)
	plugin.shutdown = C.cliproxy_plugin_shutdown_fn(C.VeilPluginShutdown)
	return 0
}

//export VeilPluginCall
func VeilPluginCall(method *C.char, request *C.uint8_t, requestLen C.size_t, response *C.cliproxy_buffer) C.int {
	if response != nil {
		response.ptr = nil
		response.len = 0
	}
	if method == nil {
		writeABIResponse(response, abiErrorEnvelope("invalid_method", "method is required"))
		return 0
	}
	// A request too large to copy stays unread, which the Host seam answers
	// as it does any call it cannot read.
	var requestBytes []byte
	if request != nil && requestLen > 0 && requestLen <= maxCGoBytesLen {
		requestBytes = unsafe.Slice((*byte)(unsafe.Pointer(request)), int(requestLen))
	}
	writeABIResponse(response, answerHost(context.Background(), C.GoString(method), requestBytes))
	return 0
}

//export VeilPluginFree
func VeilPluginFree(ptr unsafe.Pointer, _ C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
}

//export VeilPluginShutdown
func VeilPluginShutdown() {
	veilABIState.lifecycle.Lock()
	defer veilABIState.lifecycle.Unlock()
	veilABIState.RLock()
	runtime := veilABIState.runtime
	veilABIState.RUnlock()
	if runtime != nil {
		runtime.close()
	}
	veilABIState.Lock()
	veilABIState.runtime, veilABIState.host = nil, nil
	veilABIState.hostV2.Store(nil)
	veilABIState.Unlock()
}

// answerHost hands a call of the Host to the current runtime, if there is one.
func answerHost(ctx context.Context, method string, request []byte) []byte {
	veilABIState.RLock()
	runtime := veilABIState.runtime
	veilABIState.RUnlock()
	return runtime.answer(ctx, method, request)
}

// minSchemaVersion is the lowest plugin schema Veil accepts (every CPA v8
// offers at least 5). maxSchemaVersion follows the linked CLIProxyAPI v8 SDK.
const minSchemaVersion uint32 = 5
const maxSchemaVersion uint32 = pluginabi.SchemaVersion

// originalSchemaVersion is the schema of a Host that offers none.
const originalSchemaVersion uint32 = 1

// schemaFor negotiates the schema Veil registers with on a Host that offers
// host. A Host that does not meet minSchemaVersion still gets a registration
// in originalSchemaVersion so Veil can fail closed instead of letting the Host
// skip it (ADR-0002).
func schemaFor(host uint32) uint32 {
	if host < minSchemaVersion {
		return originalSchemaVersion
	}
	if host > maxSchemaVersion {
		return maxSchemaVersion
	}
	return host
}

// hostTooOld says why Veil stops every request of a Host that offers schema
// host, and nothing for a Host Veil works with.
func hostTooOld(host uint32) string {
	if host >= minSchemaVersion {
		return ""
	}
	offers := "no plugin schema"
	if host > 0 {
		offers = fmt.Sprintf("plugin schema %d", host)
	}
	return fmt.Sprintf("this CLIProxyAPI offers %s and Veil needs %d, which CLIProxyAPI v8 has; upgrade CLIProxyAPI", offers, minSchemaVersion)
}

func newABIRegistration(metadata pluginapi.Metadata, hostSchema uint32) abiRegistration {
	schema := schemaFor(hostSchema)
	omitBodies := schema >= pluginabi.SchemaVersionResponseInterceptorOmitRequestBodies
	return abiRegistration{
		SchemaVersion: schema,
		Metadata:      metadata,
		Capabilities: abiCapabilities{
			RequestInterceptor:                       true,
			ResponseInterceptor:                      true,
			ResponseInterceptorOmitRequestBodies:     omitBodies,
			StreamChunkInterceptor:                   true,
			StreamChunkOmitRequestBodiesOnHeaderInit: omitBodies,
			RequestLifecycle:                         true,
			ManagementAPI:                            true,
		},
	}
}

type abiOKResponse struct {
	OK     bool `json:"ok"`
	Result any  `json:"result"`
}

func abiOKEnvelope(v any) ([]byte, error) {
	return json.Marshal(abiOKResponse{OK: true, Result: v})
}

func abiErrorEnvelope(code, message string) []byte {
	raw, _ := json.Marshal(abiEnvelope{OK: false, Error: &abiError{Code: code, Message: message}})
	return raw
}

func writeABIResponse(response *C.cliproxy_buffer, raw []byte) {
	if response == nil || len(raw) == 0 {
		return
	}
	ptr := C.CBytes(raw)
	if ptr == nil {
		return
	}
	response.ptr = ptr
	response.len = C.size_t(len(raw))
}
