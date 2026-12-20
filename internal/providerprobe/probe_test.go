package providerprobe_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go-voy/pkg/aigw"

	"aigw-control-plane/internal/providerprobe"
)

func TestDetectBaseNormalization(t *testing.T) {
	cases := []struct {
		raw   string
		proto providerprobe.Protocol
		want  string
	}{
		{"https://api.example.com", providerprobe.ProtoChat, "https://api.example.com/v1"},
		{"https://api.example.com/v1/chat/completions", providerprobe.ProtoChat, "https://api.example.com/v1"},
		{"https://api.example.com/v1", providerprobe.ProtoAnthropic, "https://api.example.com"},
		{"https://api.example.com/v1/messages", providerprobe.ProtoAnthropic, "https://api.example.com"},
		{"https://generativelanguage.googleapis.com", providerprobe.ProtoGemini, "https://generativelanguage.googleapis.com/v1beta"},
		{"https://generativelanguage.googleapis.com/v1", providerprobe.ProtoGemini, "https://generativelanguage.googleapis.com/v1beta"},
		{"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent", providerprobe.ProtoGemini, "https://generativelanguage.googleapis.com/v1beta"},
		{"https://proxy.example.com/custom/v1/responses", providerprobe.ProtoResponses, "https://proxy.example.com/custom/v1"},
	}
	for _, tc := range cases {
		got := providerprobe.DetectBase(tc.raw, tc.proto)
		if got != tc.want {
			t.Errorf("DetectBase(%q, %q) = %q, want %q", tc.raw, tc.proto, got, tc.want)
		}
	}
}

func TestListModelsPaginationAuthFallbackAndFiltering(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		// Simulate strict Anthropic-style gateway rejecting dual auth headers.
		if r.Header.Get("Authorization") != "" && r.Header.Get("x-api-key") != "" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"send only one auth header"}}`))
			return
		}
		if r.Header.Get("x-api-key") != "sk-valid" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		after := r.URL.Query().Get("after_id")
		if after == "" {
			_, _ = w.Write([]byte(`{
				"data": [
					{"id": "claude-sonnet-4-6", "display_name": "Claude Sonnet 4.6"},
					{"id": "text-embedding-3-large"},
					{"id": "dall-e-3"}
				],
				"has_more": true,
				"last_id": "dall-e-3"
			}`))
			return
		}
		if after == "dall-e-3" {
			_, _ = w.Write([]byte(`{
				"data": [
					{"id": "claude-haiku-4-5", "display_name": "Claude Haiku 4.5"},
					{"id": "bge-reranker-v2-m3"}
				],
				"has_more": false
			}`))
			return
		}
		http.Error(w, "unexpected cursor", http.StatusBadRequest)
	}))
	defer ts.Close()

	prober := providerprobe.NewProber(aigw.BaseURLPolicy{BlockPrivateIPs: false})
	res, err := prober.ListModels(context.Background(), providerprobe.Draft{
		BaseURL:  ts.URL,
		APIStyle: "API_STYLE_ANTHROPIC_MESSAGES",
		APIKey:   "sk-valid\nsk-second-ignored",
	})
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	if len(res.Models) != 2 {
		t.Fatalf("expected 2 chat models, got %+v", res.Models)
	}
	if res.Models[0].ID != "claude-sonnet-4-6" || res.Models[0].Name != "Claude Sonnet 4.6" {
		t.Fatalf("unexpected model[0]: %+v", res.Models[0])
	}
	if res.Models[1].ID != "claude-haiku-4-5" {
		t.Fatalf("unexpected model[1]: %+v", res.Models[1])
	}
	if res.Retrieval != 2 {
		t.Fatalf("expected retrieval=2 (embedding + rerank), got %d", res.Retrieval)
	}
}

func TestListModelsStrictPaginationFailsOnStalledCursor(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Stalled pagination: keeps returning same last_id with has_more=true.
		_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4o"}],"has_more":true,"last_id":"gpt-4o"}`))
	}))
	defer ts.Close()

	prober := providerprobe.NewProber(aigw.BaseURLPolicy{BlockPrivateIPs: false})
	if _, err := prober.ListModels(context.Background(), providerprobe.Draft{
		ModelsURL: ts.URL + "/v1/models",
		APIKey:    "sk-test",
	}); err == nil {
		t.Fatal("expected stalled pagination to fail rather than returning truncated list")
	}
}

func TestListModelsGeminiProtocol(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1beta/models" || r.Header.Get("x-goog-api-key") != "gm-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("pageToken") == "" {
			_, _ = w.Write([]byte(`{
				"models": [
					{"name":"models/gemini-2.5-pro","displayName":"Gemini 2.5 Pro","supportedGenerationMethods":["generateContent"]},
					{"name":"models/text-embedding-004","displayName":"Embedding","supportedGenerationMethods":["embedContent"]},
					{"name":"models/imagen-3.0-generate","displayName":"Imagen","supportedGenerationMethods":["generateContent"]}
				],
				"nextPageToken": "p2"
			}`))
			return
		}
		_, _ = w.Write([]byte(`{
			"models": [
				{"name":"models/gemini-2.5-flash","displayName":"Gemini 2.5 Flash","supportedGenerationMethods":["generateContent"]}
			]
		}`))
	}))
	defer ts.Close()

	prober := providerprobe.NewProber(aigw.BaseURLPolicy{BlockPrivateIPs: false})
	res, err := prober.ListModels(context.Background(), providerprobe.Draft{
		GeminiURL: ts.URL,
		APIKey:    "gm-key",
	})
	if err != nil {
		t.Fatalf("ListModels Gemini: %v", err)
	}
	if len(res.Models) != 2 || res.Models[0].ID != "gemini-2.5-pro" || res.Models[1].ID != "gemini-2.5-flash" {
		t.Fatalf("unexpected gemini models: %+v", res.Models)
	}
	if res.Retrieval != 1 {
		t.Fatalf("expected gemini retrieval=1, got %d", res.Retrieval)
	}
}

func TestDetectRetriesStreamVerificationAndMatrix(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)

		switch r.URL.Path {
		case "/proxy/chat/completions":
			// Simulate missing /v1 returning 404 -> should retry at /proxy/v1/chat/completions.
			http.NotFound(w, r)
			return
		case "/proxy/v1/chat/completions":
			// Require max_completion_tokens AND stream:true!
			if _, hasOld := req["max_tokens"]; hasOld {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"Unsupported parameter: max_tokens. Use max_completion_tokens instead."}}`))
				return
			}
			if stream, _ := req["stream"].(bool); !stream {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"Stream must be set to true"}}`))
				return
			}
			if req["model"] == "fake-200-model" {
				// Simulate a relay returning HTTP 200 SSE with an in-stream error JSON.
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte("data: {\"error\":{\"message\":\"insufficient quota\"}}\n\n"))
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"}}]}\n\ndata: [DONE]\n\n"))
			return
		case "/proxy/v1/messages":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","content":[{"type":"text","text":"hi"}]}`))
			return
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	prober := providerprobe.NewProber(aigw.BaseURLPolicy{BlockPrivateIPs: false})

	// Mode A: single protocol detection with /v1 auto-fix + max_completion_tokens + stream retry.
	resA, err := prober.Detect(context.Background(), providerprobe.Draft{
		BaseURL: ts.URL + "/proxy",
		APIKey:  "sk-test",
	}, providerprobe.DetectRequest{
		Picked: []string{"deepseek-chat", "claude-sonnet-4-6"},
	})
	if err != nil {
		t.Fatalf("Detect Mode A: %v", err)
	}
	byProto := make(map[providerprobe.Protocol]providerprobe.Detection)
	for _, d := range resA.Results {
		byProto[d.Protocol] = d
	}
	if !byProto[providerprobe.ProtoChat].OK || byProto[providerprobe.ProtoChat].V1 != ts.URL+"/proxy/v1" {
		t.Fatalf("expected chat OK with v1 auto-fix, got %+v", byProto[providerprobe.ProtoChat])
	}
	if !byProto[providerprobe.ProtoAnthropic].OK {
		t.Fatalf("expected anthropic OK, got %+v", byProto[providerprobe.ProtoAnthropic])
	}
	if byProto[providerprobe.ProtoResponses].OK {
		t.Fatalf("expected responses 404 failure, got %+v", byProto[providerprobe.ProtoResponses])
	}

	// Mode B: Matrix detection verifies fake-200 SSE error fails and image model is skipped.
	resB, err := prober.Detect(context.Background(), providerprobe.Draft{
		BaseURL: ts.URL + "/proxy",
		APIKey:  "sk-test",
	}, providerprobe.DetectRequest{
		DetectModels: []string{"deepseek-chat", "fake-200-model", "dall-e-3"},
	})
	if err != nil {
		t.Fatalf("Detect Mode B: %v", err)
	}
	if len(resB.Models) != 3 {
		t.Fatalf("expected 3 matrix rows, got %d", len(resB.Models))
	}
	// fake-200-model on chat must fail with stream error!
	fakeChat := resB.Models[1].Results[0]
	if fakeChat.OK || !strings.Contains(fakeChat.Error, "insufficient quota") {
		t.Fatalf("expected fake-200 SSE error to be caught, got %+v", fakeChat)
	}
	// dall-e-3 must be skipped!
	imgCell := resB.Models[2].Results[0]
	if imgCell.OK || !strings.Contains(imgCell.Error, "skipped") {
		t.Fatalf("expected image model skipped, got %+v", imgCell)
	}
}

func TestCatalogCacheKeepDeadSidesAndDropGonePicks(t *testing.T) {
	cache := providerprobe.NewCatalogCache()

	// Initial fetch with two sides: chat + gemini.
	_, snap1 := cache.SaveLiveSides("pool/multi", &providerprobe.ListResult{
		Models: []providerprobe.ModelEntry{
			{ID: "gpt-4o"},
			{ID: "gpt-4-legacy"},
			{ID: "gemini-2.5-pro"},
		},
		BySide: map[string][]providerprobe.ModelEntry{
			"chat:https://a":   {{ID: "gpt-4o"}, {ID: "gpt-4-legacy"}},
			"gemini:https://b": {{ID: "gemini-2.5-pro"}},
		},
	})
	if len(snap1.Models) != 3 {
		t.Fatalf("expected 3 initial models, got %+v", snap1.Models)
	}

	// Second fetch: chat drops gpt-4-legacy, gemini side is temporarily dead.
	before, snap2 := cache.SaveLiveSides("pool/multi", &providerprobe.ListResult{
		Models: []providerprobe.ModelEntry{{ID: "gpt-4o"}},
		BySide: map[string][]providerprobe.ModelEntry{
			"chat:https://a": {{ID: "gpt-4o"}},
		},
		DeadSides: []string{"gemini:https://b"},
	})
	if len(snap2.Models) != 2 {
		t.Fatalf("expected keepDeadSides to retain gemini-2.5-pro + gpt-4o, got %+v", snap2.Models)
	}

	// DropGonePicks should drop gpt-4-legacy, keep gpt-4o, keep gemini-2.5-pro, AND keep manually-typed my-custom-model.
	updated, dropped := providerprobe.DropGonePicks(before, snap2.Models, []string{"gpt-4o", "gpt-4-legacy", "gemini-2.5-pro", "my-custom-model"})
	if len(dropped) != 1 || dropped[0] != "gpt-4-legacy" {
		t.Fatalf("expected only gpt-4-legacy dropped, got %v", dropped)
	}
	if len(updated) != 3 {
		t.Fatalf("expected 3 kept models including manual model, got %v", updated)
	}

	// Cooldown check on failed provider.
	cache.RecordFailure("pool/broken", context.DeadlineExceeded)
	now := time.Now().UTC()
	if cache.NeedsBackgroundFetch("pool/broken", now) {
		t.Fatal("expected cooldown to suppress immediate background retry")
	}
	if !cache.NeedsBackgroundFetch("pool/broken", now.Add(2*time.Minute)) {
		t.Fatal("expected background retry after cooldown expires")
	}
}

func TestSSRFPolicyBlocksDisallowedDomain(t *testing.T) {
	prober := providerprobe.NewProber(aigw.BaseURLPolicy{
		AllowedDomains:  []string{"api.openai.com"},
		BlockPrivateIPs: true,
	})
	if _, err := prober.ListModels(context.Background(), providerprobe.Draft{
		BaseURL: "http://127.0.0.1:8080",
		APIKey:  "sk-x",
	}); err == nil {
		t.Fatal("expected SSRF policy to block private IP")
	}
}
