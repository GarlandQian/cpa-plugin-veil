package main

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/GarlandQian/cpa-plugin-veil/internal/vault"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	wire "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi/v2"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func callV2(t *testing.T, r *pluginRuntime, method string, in, out any) error {
	t.Helper()
	k, ok := wire.Lookup(wire.Plugin, method)
	if !ok {
		t.Fatalf("unknown ABI v2 method %q", method)
	}
	f, err := wire.Encode(k, wire.Request, in)
	if err != nil {
		t.Fatalf("encode %s: %v", method, err)
	}
	reply, err := wire.Handle(f, nil, func(call *wire.Call) (*wire.Result, error) {
		return r.answerV2(context.Background(), call)
	})
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	return wire.Decode(reply, out)
}

func TestABIV2RoundTripQuiesceAndFailClosed(t *testing.T) {
	r := &pluginRuntime{abiVersion: 2}
	defer r.close()
	var reg abiRegistration
	if err := callV2(t, r, pluginabi.MethodPluginRegister, abiLifecycleRequest{
		ConfigYAML:    []byte("key: '" + strings.Repeat("42", 32) + "'\n"),
		PluginDir:     t.TempDir(),
		SchemaVersion: pluginabi.SchemaVersion,
	}, &reg); err != nil {
		t.Fatal(err)
	}
	if reg.SchemaVersion != pluginabi.SchemaVersion {
		t.Fatalf("schema = %d, want %d", reg.SchemaVersion, pluginabi.SchemaVersion)
	}
	if !reg.Capabilities.ResponseInterceptorOmitRequestBodies || !reg.Capabilities.StreamChunkOmitRequestBodiesOnHeaderInit {
		t.Fatalf("expected omit-request-bodies capabilities on schema %d: %+v", reg.SchemaVersion, reg.Capabilities)
	}
	if err := callV2(t, r, pluginabi.MethodPluginQuiesce, struct{}{}, nil); err != nil {
		t.Fatalf("quiesce failed: %v", err)
	}

	// Host CallerScope isolates Gemini ?key=-like requests that lack auth headers.
	var reqResp abiRequestInterceptResponse
	rawBody := []byte(`{"model":"gemini-2.5","input":"mail ` + seamEmail + `"}`)
	if err := callV2(t, r, pluginabi.MethodRequestInterceptBefore, map[string]any{
		"RequestID":    "v2-1",
		"SourceFormat": "gemini",
		"Model":        "gemini-2.5",
		"CallerScope":  "gemini-tenant-a",
		"Body":         rawBody,
	}, &reqResp); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(reqResp.Body), seamEmail) || !emailPlaceholder.Match(reqResp.Body) {
		t.Fatalf("v2 request not masked: %s", reqResp.Body)
	}
	ph := emailPlaceholder.FindString(string(reqResp.Body))

	// Same caller scope restores; a different caller scope does not.
	var otherResp pluginapi.ResponseInterceptResponse
	if err := callV2(t, r, pluginabi.MethodResponseInterceptAfter, map[string]any{
		"RequestID":   "v2-other",
		"CallerScope": "gemini-tenant-b",
		"Body":        []byte(`{"text":"` + ph + `"}`),
	}, &otherResp); err != nil {
		t.Fatal(err)
	}
	if len(otherResp.Body) != 0 {
		t.Fatalf("cross-scope restore leaked: %s", otherResp.Body)
	}

	var sameResp pluginapi.ResponseInterceptResponse
	if err := callV2(t, r, pluginabi.MethodResponseInterceptAfter, map[string]any{
		"RequestID":   "v2-1",
		"CallerScope": "gemini-tenant-a",
		"Body":        []byte(`{"text":"` + ph + `"}`),
	}, &sameResp); err != nil {
		t.Fatal(err)
	}
	if string(sameResp.Body) != `{"text":"`+seamEmail+`"}` {
		t.Fatalf("same-scope restore = %s", sameResp.Body)
	}

	// Binary responses and streams pass through untouched even if bytes contain a placeholder.
	var binResp pluginapi.ResponseInterceptResponse
	if err := callV2(t, r, pluginabi.MethodResponseInterceptAfter, map[string]any{
		"RequestID":       "v2-bin",
		"CallerScope":     "gemini-tenant-a",
		"ResponseHeaders": http.Header{"Content-Type": {"audio/mpeg"}},
		"Body":            []byte(ph),
	}, &binResp); err != nil {
		t.Fatal(err)
	}
	if len(binResp.Body) != 0 {
		t.Fatalf("binary response was rewritten: %s", binResp.Body)
	}

	var chunkInit pluginapi.StreamChunkInterceptResponse
	if err := callV2(t, r, pluginabi.MethodResponseInterceptStreamChunk, map[string]any{
		"RequestID":       "v2-bin-stream",
		"CallerScope":     "gemini-tenant-a",
		"ResponseHeaders": http.Header{"Content-Type": {"audio/wav; rate=24000"}},
		"ChunkIndex":      pluginapi.StreamChunkHeaderInitIndex,
	}, &chunkInit); err != nil {
		t.Fatal(err)
	}
	var chunkOut pluginapi.StreamChunkInterceptResponse
	if err := callV2(t, r, pluginabi.MethodResponseInterceptStreamChunk, map[string]any{
		"RequestID":  "v2-bin-stream",
		"CallerScope": "gemini-tenant-a",
		"ChunkIndex": 0,
		"Body":       []byte(ph),
	}, &chunkOut); err != nil {
		t.Fatal(err)
	}
	if len(chunkOut.Body) != 0 || chunkOut.DropChunk {
		t.Fatalf("binary stream chunk was rewritten: %+v", chunkOut)
	}

	// Unexpected type on optional Metadata/CallerScope must not fail the hook.
	var tolerantResp abiRequestInterceptResponse
	if err := callV2(t, r, pluginabi.MethodRequestInterceptBefore, map[string]any{
		"RequestID":   "v2-tolerant",
		"CallerScope": map[string]any{"nested": 1},
		"Metadata":    "unexpected",
		"Body":        rawBody,
	}, &tolerantResp); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(tolerantResp.Body), seamEmail) || tolerantResp.Terminate {
		t.Fatalf("tolerant v2 decode unexpected result: %+v", tolerantResp)
	}

	// Closed runtime must still fail closed with Terminate instead of returning an error.
	r.close()
	var stopped abiRequestInterceptResponse
	if err := callV2(t, r, pluginabi.MethodRequestInterceptBefore, map[string]any{
		"RequestID": "v2-closed",
		"Body":      rawBody,
	}, &stopped); err != nil {
		t.Fatalf("closed v2 request hook returned an error (would fail open): %v", err)
	}
	if !stopped.Terminate || strings.Contains(string(stopped.Body), seamEmail) {
		t.Fatalf("closed v2 request hook did not fail closed: %+v", stopped)
	}
}

func TestResolveScopePrecedence(t *testing.T) {
	hdr := vault.ScopeOf(bearer("client-a"))
	if got := vault.ResolveScope(hdr, "host-1"); got != hdr {
		t.Fatalf("header scope lost precedence: got %q want %q", got, hdr)
	}
	if got := vault.ResolveScope(vault.DefaultScope, "host-1"); got != "host:host-1" {
		t.Fatalf("host caller scope = %q, want host:host-1", got)
	}
	if got := vault.ResolveScope(vault.DefaultScope, "  "); got != vault.DefaultScope {
		t.Fatalf("blank caller scope = %q, want default", got)
	}
}

func TestSchema13OmitsRequestBodiesAndSchema10DoesNot(t *testing.T) {
	reg10 := newABIRegistration(pluginMetadata(), 10)
	if reg10.SchemaVersion != 10 || reg10.Capabilities.ResponseInterceptorOmitRequestBodies || reg10.Capabilities.StreamChunkOmitRequestBodiesOnHeaderInit {
		t.Fatalf("schema 10 registration = %+v", reg10)
	}
	reg13 := newABIRegistration(pluginMetadata(), 13)
	if reg13.SchemaVersion != 13 || !reg13.Capabilities.ResponseInterceptorOmitRequestBodies || !reg13.Capabilities.StreamChunkOmitRequestBodiesOnHeaderInit {
		t.Fatalf("schema 13 registration = %+v", reg13)
	}
	// Quiesce on ABI 1 returns ok envelope.
	r := &pluginRuntime{}
	if out := r.answer(context.Background(), pluginabi.MethodPluginQuiesce, []byte(`{}`)); !strings.Contains(string(out), `"ok":true`) {
		t.Fatalf("quiesce ABI 1 = %s", out)
	}
}
