package main

/*
#include <stdint.h>
*/
import "C"

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unsafe"

	"github.com/GarlandQian/cpa-plugin-veil/internal/vault"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	wire "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi/v2"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi/v2/native"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

//export cliproxy_plugin_init_v2
func cliproxy_plugin_init_v2(hostTable, pluginTable unsafe.Pointer) C.int {
	veilABIState.lifecycle.Lock()
	defer veilABIState.lifecycle.Unlock()
	veilABIState.RLock()
	previous := veilABIState.runtime
	veilABIState.RUnlock()
	if previous != nil {
		previous.close()
	}
	runtime := &pluginRuntime{abiVersion: 2}
	veilABIState.Lock()
	veilABIState.host = nil
	veilABIState.hostV2.Store(nil)
	veilABIState.runtime = runtime
	veilABIState.Unlock()

	rc := native.Init(hostTable, pluginTable, veilV2Invoke, VeilPluginShutdown)
	if rc != 0 {
		runtime.close()
		veilABIState.Lock()
		veilABIState.runtime = nil
		veilABIState.Unlock()
	}
	return C.int(rc)
}

type abiV2RequestIntercept struct {
	RequestID      string
	SourceFormat   string
	Model          string
	RequestedModel string
	Headers        http.Header
	Body           []byte
	CallerScope    any
	Metadata       any
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type abiV2ResponseIntercept struct {
	RequestID       string
	RequestHeaders  any
	ResponseHeaders any
	Body            []byte
	CallerScope     any
	Metadata        any
	HostCallbackID  string `json:"host_callback_id,omitempty"`
}

type abiV2StreamChunkIntercept struct {
	RequestID       string
	RequestHeaders  any
	ResponseHeaders any
	Body            []byte
	ChunkIndex      int
	CallerScope     any
	Metadata        any
	HostCallbackID  string `json:"host_callback_id,omitempty"`
}

func veilV2Invoke(call *wire.Call) (*wire.Result, error) {
	if call == nil {
		return nil, fmt.Errorf("veil ABI v2 call is nil")
	}
	client := call.HostClient()
	veilABIState.hostV2.Store(&client)
	veilABIState.RLock()
	runtime := veilABIState.runtime
	veilABIState.RUnlock()
	return runtime.answerV2(context.Background(), call)
}

func (r *pluginRuntime) answerV2(ctx context.Context, call *wire.Call) (res *wire.Result, err error) {
	method := call.Method()
	if method == pluginabi.MethodPluginQuiesce {
		return nil, nil
	}
	isRequestHook := method == pluginabi.MethodRequestInterceptBefore || method == pluginabi.MethodRequestInterceptAfter
	if isRequestHook {
		// ADR-0002: a request hook never answers ABI 2 with a failure, since
		// the host carries on with the original body when it does.
		defer func() {
			if rec := recover(); rec != nil {
				pluginLog(ctx, logLevelError, fmt.Sprintf("veil stopped a request: %s panicked: %v", method, rec), nil)
				res = &wire.Result{Data: stoppedAnswer("", nil, stoppedUnreadable)}
				err = nil
			}
		}()
	} else {
		defer func() {
			if rec := recover(); rec != nil {
				res, err = nil, fmt.Errorf("veil %s panicked: %v", method, rec)
			}
		}()
	}

	if r == nil {
		if isRequestHook {
			return r.stopUnmaskedV2(ctx, method, call, errNotInitialized), nil
		}
		return nil, errNotInitialized
	}

	switch method {
	case pluginabi.MethodPluginRegister, pluginabi.MethodPluginReconfigure:
		var req abiLifecycleRequest
		if errDecode := call.Decode(&req); errDecode != nil {
			return nil, errDecode
		}
		reg, errReg := r.registerRequest(ctx, method, req)
		if errReg != nil {
			return nil, errReg
		}
		return &wire.Result{Data: reg}, nil
	}

	p, done, errPlugin := r.begin()
	if errPlugin != nil {
		if isRequestHook {
			return r.stopUnmaskedV2(ctx, method, call, errPlugin), nil
		}
		return nil, errPlugin
	}
	defer done()

	switch method {
	case pluginabi.MethodRequestInterceptBefore, pluginabi.MethodRequestInterceptAfter:
		var raw abiV2RequestIntercept
		if errDecode := call.Borrow(&raw); errDecode != nil {
			start := time.Now()
			p.keepStopped(abiRequestInterceptRequest{}, start)
			return &wire.Result{Data: stop(ctx, abiRequestInterceptRequest{}, method+": the call cannot be read: "+errDecode.Error(), stoppedUnreadable)}, nil
		}
		req := abiRequestInterceptRequest{
			RequestID:      raw.RequestID,
			SourceFormat:   raw.SourceFormat,
			Model:          raw.Model,
			RequestedModel: raw.RequestedModel,
			Headers:        raw.Headers,
			Body:           raw.Body,
			CallerScope:    callerScopeFromAny(raw.CallerScope, raw.Metadata),
			HostCallbackID: raw.HostCallbackID,
		}
		return &wire.Result{Data: p.interceptRequest(withHostCallbackID(ctx, req.HostCallbackID), req, method == pluginabi.MethodRequestInterceptBefore)}, nil
	case pluginabi.MethodRequestComplete:
		var comp abiRequestCompletion
		if errDecode := call.Borrow(&comp); errDecode != nil {
			return nil, errDecode
		}
		p.trips.Complete(comp.RequestID)
		return &wire.Result{Data: struct{}{}}, nil
	case pluginabi.MethodResponseInterceptAfter:
		var raw abiV2ResponseIntercept
		if errDecode := call.Borrow(&raw); errDecode != nil {
			return nil, errDecode
		}
		req := abiResponseInterceptRequest{
			RequestID:           raw.RequestID,
			Body:                raw.Body,
			CallerScope:         callerScopeFromAny(raw.CallerScope, raw.Metadata),
			ResponseContentType: headerFirstFromAny(raw.ResponseHeaders, "Content-Type"),
			HostCallbackID:      raw.HostCallbackID,
			scope:               headerScopeFromAny(raw.RequestHeaders),
			hasScope:            true,
		}
		return &wire.Result{Data: p.interceptResponse(withHostCallbackID(ctx, req.HostCallbackID), req)}, nil
	case pluginabi.MethodResponseInterceptStreamChunk:
		var raw abiV2StreamChunkIntercept
		if errDecode := call.Borrow(&raw); errDecode != nil {
			return nil, errDecode
		}
		req := abiStreamChunkInterceptRequest{
			RequestID:           raw.RequestID,
			Body:                raw.Body,
			ChunkIndex:          raw.ChunkIndex,
			CallerScope:         callerScopeFromAny(raw.CallerScope, raw.Metadata),
			ResponseContentType: headerFirstFromAny(raw.ResponseHeaders, "Content-Type"),
			HostCallbackID:      raw.HostCallbackID,
			scope:               headerScopeFromAny(raw.RequestHeaders),
			hasScope:            true,
		}
		return &wire.Result{Data: p.interceptStreamChunk(withHostCallbackID(ctx, req.HostCallbackID), req)}, nil
	case pluginabi.MethodManagementRegister:
		var req pluginapi.ManagementRegistrationRequest
		if errDecode := call.Decode(&req); errDecode != nil {
			return nil, errDecode
		}
		return &wire.Result{Data: managementRoutes(req.ResourceBasePath)}, nil
	case pluginabi.MethodManagementHandle:
		var req abiManagementRequest
		if errDecode := call.Decode(&req); errDecode != nil {
			return nil, errDecode
		}
		return &wire.Result{Data: p.handleManagement(req.ManagementRequest)}, nil
	default:
		return nil, fmt.Errorf("unknown method: %s", method)
	}
}

func (r *pluginRuntime) stopUnmaskedV2(ctx context.Context, method string, call *wire.Call, cause error) *wire.Result {
	var raw abiV2RequestIntercept
	if errDecode := call.Borrow(&raw); errDecode != nil {
		return &wire.Result{Data: stop(ctx, abiRequestInterceptRequest{}, method+": "+cause.Error(), stoppedUnreadable)}
	}
	if len(raw.Body) == 0 {
		return &wire.Result{Data: abiRequestInterceptResponse{}}
	}
	req := abiRequestInterceptRequest{
		RequestID:      raw.RequestID,
		SourceFormat:   raw.SourceFormat,
		Model:          raw.Model,
		RequestedModel: raw.RequestedModel,
		Headers:        raw.Headers,
		Body:           raw.Body,
		CallerScope:    callerScopeFromAny(raw.CallerScope, raw.Metadata),
		HostCallbackID: raw.HostCallbackID,
	}
	return &wire.Result{Data: stop(withHostCallbackID(ctx, req.HostCallbackID), req, method+": "+cause.Error(), stoppedUnreadable)}
}

func callerScopeFromAny(callerScope, metadata any) string {
	if s, ok := callerScope.(string); ok && strings.TrimSpace(s) != "" {
		return s
	}
	if m, ok := metadata.(map[string]any); ok {
		if s, ok := m[pluginapi.CallerScopeMetadataKey].(string); ok {
			return s
		}
	}
	return ""
}

func headerScopeFromAny(headers any) string {
	switch h := headers.(type) {
	case http.Header:
		return vault.ScopeOf(h)
	case map[string]any:
		return vault.ScopeFromValues(
			headerFirstFromAny(h, "Authorization"),
			headerFirstFromAny(h, "X-Api-Key"),
			headerFirstFromAny(h, "X-Goog-Api-Key"),
		)
	default:
		return vault.DefaultScope
	}
}

func headerFirstFromAny(headers any, target string) string {
	switch h := headers.(type) {
	case http.Header:
		return h.Get(target)
	case map[string]any:
		for k, v := range h {
			if !strings.EqualFold(k, target) {
				continue
			}
			switch vals := v.(type) {
			case []string:
				if len(vals) > 0 {
					return vals[0]
				}
			case []any:
				if len(vals) > 0 {
					if s, ok := vals[0].(string); ok {
						return s
					}
				}
			case string:
				return vals
			}
		}
	}
	return ""
}
