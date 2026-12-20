package chatpage

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	testVKA = "vk_alpha001.secretA1234567890"
	testVKB = "vk_beta0002.secretB1234567890"
)

func TestEmbeddedChatDemoZipIntegrity(t *testing.T) {
	sum := sha256.Sum256(embeddedChatDemoZip)
	got := hex.EncodeToString(sum[:])
	if got != EmbeddedChatDemoZipSHA256 {
		t.Fatalf("embedded chat-demo zip SHA-256 mismatch: got %s, want %s", got, EmbeddedChatDemoZipSHA256)
	}
	files, err := loadPatchedChatDemoZipBytes(embeddedChatDemoZip)
	if err != nil {
		t.Fatalf("loadPatchedChatDemoZipBytes failed: %v", err)
	}
	idx, ok := files["index.html"]
	if !ok {
		t.Fatalf("missing index.html in patched official zip")
	}
	if !strings.Contains(string(idx.data), `<script defer src="bridge.js"></script><script defer src="static/js/main`) {
		t.Fatalf("bridge.js not injected before main script in official index.html")
	}
	foundMain := false
	for name, asset := range files {
		if strings.HasPrefix(name, "static/js/main.") && strings.HasSuffix(name, ".js") {
			foundMain = true
			if !strings.Contains(string(asset.data), `let m=location.origin+"/deepseek-chat"`) {
				t.Fatalf("%s missing patched origin", name)
			}
			if strings.Contains(string(asset.data), `let m="https://api.deepseek.com"`) {
				t.Fatalf("%s still contains unpatched DeepSeek origin", name)
			}
			if !asset.immutable {
				t.Fatalf("%s should be marked immutable", name)
			}
		}
	}
	if !foundMain {
		t.Fatalf("no static/js/main.*.js found in official chat-demo zip")
	}
	if b, ok := files["bridge.js"]; !ok || len(b.data) == 0 || strings.Contains(string(b.data), "magpie-deepseek-chat") {
		t.Fatalf("bridge.js missing or contains disallowed placeholder key")
	}
}

func TestStaticServingAndCSP(t *testing.T) {
	h := New(Options{DataPlaneURL: "http://127.0.0.1:10080"})

	// Bare /deepseek-chat redirects to /deepseek-chat/
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/deepseek-chat", nil))
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/deepseek-chat/" {
		t.Fatalf("expected 301 -> /deepseek-chat/, got %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// /deepseek-chat/ serves patched official index.html with strict CSP
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/deepseek-chat/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "default-src 'self'") {
		t.Fatalf("unexpected CSP: %q", csp)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
	if !strings.Contains(rec.Body.String(), `<script defer src="bridge.js"></script>`) || !strings.Contains(rec.Body.String(), `static/js/main.`) {
		t.Fatalf("index.html missing bridge.js or official main bundle reference")
	}

	// bridge.js served with JS MIME type
	r2 := httptest.NewRecorder()
	h.ServeHTTP(r2, httptest.NewRequest(http.MethodGet, "/deepseek-chat/bridge.js", nil))
	if r2.Code != http.StatusOK || r2.Body.Len() == 0 {
		t.Fatalf("bridge.js failed: status=%d len=%d", r2.Code, r2.Body.Len())
	}

	// Path traversal rejected
	req := httptest.NewRequest(http.MethodGet, "/deepseek-chat/..%2Fetc/passwd", nil)
	req.URL.RawPath = "/deepseek-chat/..%2Fetc/passwd"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound {
		t.Fatalf("expected 400/404 for traversal, got %d", rec.Code)
	}
}

func TestChatDemoZipRuntimePatching(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "chat-demo.zip")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	addFile := func(name, content string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, content)
	}
	addFile("index.html", `<!doctype html><html><head><script defer src="static/js/main.deadbeef.js"></script></head><body></body></html>`)
	addFile("static/js/main.deadbeef.js", `const a=1;let m="https://api.deepseek.com";console.log(m);`)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zipPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	h := New(Options{DataPlaneURL: "http://127.0.0.1:10080", ChatDemoZip: zipPath})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/deepseek-chat/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("zip index.html status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `<script defer src="bridge.js"></script><script defer src="static/js/main.deadbeef.js">`) {
		t.Fatalf("bridge.js not injected before main script: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/deepseek-chat/static/js/main.deadbeef.js", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("zip main.js status=%d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `let m=location.origin+"/deepseek-chat"`) {
		t.Fatalf("origin not patched in main.js: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("expected immutable Cache-Control for static/ asset, got %q", rec.Header().Get("Cache-Control"))
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/deepseek-chat/bridge.js", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
		t.Fatalf("bridge.js not mounted alongside zip assets: status=%d", rec.Code)
	}
}

func TestModelsEndpointAndVirtualKeyAuth(t *testing.T) {
	var seenPath, seenAuth string
	dp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"gpt-4o"},{"id":"deepseek-v3-flash"},{"id":"deepseek-chat"}]}`)
	}))
	defer dp.Close()

	h := New(Options{DataPlaneURL: dp.URL})

	// 1. Missing VirtualKey -> 401
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/deepseek-chat/models", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without VK, got %d", rec.Code)
	}

	// 2. Non-vk_ token -> 401
	req := httptest.NewRequest(http.MethodGet, "/deepseek-chat/models", nil)
	req.Header.Set("Authorization", "Bearer sk-not-a-virtual-key")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for non-vk token, got %d", rec.Code)
	}

	// 3. Valid VK + team header -> forwards to /teams/eng/v1/models and selects deepseek*flash as default
	req = httptest.NewRequest(http.MethodGet, "/deepseek-chat/models", nil)
	req.Header.Set("x-api-key", testVKA)
	req.Header.Set("X-AIGW-Team", "eng")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if seenPath != "/teams/eng/v1/models" {
		t.Fatalf("expected /teams/eng/v1/models, got %q", seenPath)
	}
	if seenAuth != "Bearer "+testVKA {
		t.Fatalf("expected Authorization Bearer %s, got %q", testVKA, seenAuth)
	}

	var resp struct {
		Object  string      `json:"object"`
		Data    []modelItem `json:"data"`
		Default string      `json:"default"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Default != "deepseek-v3-flash" {
		t.Fatalf("expected default=deepseek-v3-flash, got %q", resp.Default)
	}
	if len(resp.Data) != 3 {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestFileUploadIsolationAndEviction(t *testing.T) {
	dp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"deepseek-chat"}]}`)
	}))
	defer dp.Close()

	h := New(Options{DataPlaneURL: dp.URL})
	// Use a small pool in test to verify FIFO eviction.
	h.pool = newFilePool(1024, 128)

	upload := func(vk, filename string, data []byte) *httptest.ResponseRecorder {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		fw, _ := mw.CreateFormFile("file", filename)
		_, _ = fw.Write(data)
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/deepseek-chat/anthropic/v1/files", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", "Bearer "+vk)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Upload UTF-8 text file with VK A
	rec := upload(testVKA, "notes.txt", []byte("hello virtual key world"))
	if rec.Code != http.StatusOK {
		t.Fatalf("upload txt failed: %d %s", rec.Code, rec.Body.String())
	}
	var f1 struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &f1)
	if !strings.HasPrefix(f1.ID, "file_") {
		t.Fatalf("unexpected file id: %q", f1.ID)
	}

	// 2. Key B cannot read or delete Key A's file
	if _, ok := h.pool.get("vk_beta0002", f1.ID); ok {
		t.Fatalf("owner isolation violated: Key B read Key A file")
	}
	delReq := httptest.NewRequest(http.MethodDelete, "/deepseek-chat/anthropic/v1/files/"+f1.ID, nil)
	delReq.Header.Set("Authorization", "Bearer "+testVKB)
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when Key B deletes Key A file, got %d", delRec.Code)
	}

	// 3. Unsupported binary rejected with 415
	recBin := upload(testVKA, "app.bin", []byte{0x00, 0xFF, 0x01, 0xFE, 0x00, 0x88})
	if recBin.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for binary file, got %d %s", recBin.Code, recBin.Body.String())
	}

	// 4. FIFO eviction when exceeding 128 bytes total
	bigText := bytes.Repeat([]byte("A"), 110)
	rec2 := upload(testVKA, "big.txt", bigText)
	if rec2.Code != http.StatusOK {
		t.Fatalf("upload big.txt failed: %d %s", rec2.Code, rec2.Body.String())
	}
	if _, ok := h.pool.get("vk_alpha001", f1.ID); ok {
		t.Fatalf("expected f1 to be evicted by FIFO pool cap")
	}

	// 5. Key A deletes big.txt
	var f2 struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &f2)
	delReq = httptest.NewRequest(http.MethodDelete, "/deepseek-chat/anthropic/v1/files/"+f2.ID, nil)
	delReq.Header.Set("Authorization", "Bearer "+testVKA)
	delRec = httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting own file, got %d %s", delRec.Code, delRec.Body.String())
	}
}

func TestMessagesRewriteAndMultiRoundReadURLLoop(t *testing.T) {
	// Target webpage fetched by server-side read_url tool.
	webTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<html><head><title>AIGW Docs</title></head><body><h1>Hello AIGW</h1><script>evil()</script><p>VirtualKey verified.</p></body></html>`)
	}))
	defer webTarget.Close()

	var roundCounter atomic.Int32
	var round1Body, round2Body map[string]any

	// Mock go-voy data plane supporting /v1/models and /v1/messages SSE.
	dp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testVKA {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"message":"invalid vk"}}`)
			return
		}
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"deepseek-chat"}]}`)
			return
		}
		if r.URL.Path != "/v1/messages" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Cookie") != "" || r.Header.Get("Anthropic-Beta") != "" {
			t.Errorf("forbidden header leaked to upstream: cookie=%q beta=%q", r.Header.Get("Cookie"), r.Header.Get("Anthropic-Beta"))
		}

		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		n := roundCounter.Add(1)

		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)

		if n == 1 {
			round1Body = body
			inJSON, _ := json.Marshal(map[string]string{"url": webTarget.URL})
			events := []string{
				`event: message_start`,
				`data: {"type":"message_start","message":{"id":"msg_r1","role":"assistant","model":"deepseek-chat","usage":{"input_tokens":100,"output_tokens":0}}}`,
				``,
				`event: content_block_start`,
				`data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`,
				``,
				`event: content_block_delta`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Need to read URL"}}`,
				``,
				`event: content_block_stop`,
				`data: {"type":"content_block_stop","index":0}`,
				``,
				`event: content_block_start`,
				`data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"read_url","input":{}}}`,
				``,
				`event: content_block_delta`,
				fmt.Sprintf(`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":%q}}`, string(inJSON)),
				``,
				`event: content_block_stop`,
				`data: {"type":"content_block_stop","index":1}`,
				``,
				`event: message_delta`,
				`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":20}}`,
				``,
				`event: message_stop`,
				`data: {"type":"message_stop"}`,
				``,
			}
			_, _ = io.WriteString(w, strings.Join(events, "\n")+"\n")
			if flusher != nil {
				flusher.Flush()
			}
			return
		}

		round2Body = body
		events := []string{
			`event: message_start`,
			`data: {"type":"message_start","message":{"id":"msg_r2","role":"assistant","model":"deepseek-chat","usage":{"input_tokens":150,"output_tokens":0}}}`,
			``,
			`event: content_block_start`,
			`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			``,
			`event: content_block_delta`,
			`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Summary: VirtualKey verified."}}`,
			``,
			`event: content_block_stop`,
			`data: {"type":"content_block_stop","index":0}`,
			``,
			`event: message_delta`,
			`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":35}}`,
			``,
			`event: message_stop`,
			`data: {"type":"message_stop"}`,
			``,
		}
		_, _ = io.WriteString(w, strings.Join(events, "\n")+"\n")
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer dp.Close()

	h := New(Options{DataPlaneURL: dp.URL, AllowPrivateFetch: true})

	// Upload one text file owned by testVKA.
	var upBuf bytes.Buffer
	mw := multipart.NewWriter(&upBuf)
	fw, _ := mw.CreateFormFile("file", "spec.md")
	_, _ = io.WriteString(fw, "attachment body content")
	_ = mw.Close()
	upReq := httptest.NewRequest(http.MethodPost, "/deepseek-chat/anthropic/v1/files", &upBuf)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.Header.Set("Authorization", "Bearer "+testVKA)
	upRec := httptest.NewRecorder()
	h.ServeHTTP(upRec, upReq)
	var upResp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(upRec.Body.Bytes(), &upResp)

	// Send chat request with hardcoded DeepSeek persona, latest_reminder,
	// stateless m1. web_fetch_tool_result recall, uploaded file_id + missing file_id,
	// deepseek_read_url tool, and title enabled.
	recalledSig := chatSign("Page Title: Prev\nURL: https://prev.example\n\nOld body")
	reqPayload := map[string]any{
		"model":    "ignored-by-cookie-or-default",
		"system":   defaultChatSystem,
		"thinking": map[string]any{"type": "enabled"},
		"title":    map[string]any{"enabled": true},
		"tools":  []any{map[string]any{"type": "deepseek_read_url"}},
		"messages": []any{
			map[string]any{"role": "user", "content": "Read previous page"},
			map[string]any{
				"role": "assistant",
				"content": []any{
					map[string]any{"type": "web_fetch_tool_result", "tool_use_id": "t0", "signature": recalledSig},
					map[string]any{"type": "text", "text": "Done reading prev."},
				},
			},
			map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{"type": "latest_reminder", "text": "Now is 2026"},
					map[string]any{"type": "document", "source": map[string]any{"type": "file", "file_id": upResp.ID}},
					map[string]any{"type": "document", "source": map[string]any{"type": "file", "file_id": "file_missing_999"}},
					map[string]any{"type": "text", "text": "请阅读这个网页并总结内容"},
				},
			},
		},
	}
	rawReq, _ := json.Marshal(reqPayload)
	req := httptest.NewRequest(http.MethodPost, "/deepseek-chat/anthropic/v1/messages", bytes.NewReader(rawReq))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testVKA)
	req.Header.Set("Anthropic-Beta", "should-be-stripped")
	req.AddCookie(&http.Cookie{Name: "session", Value: "should-not-leak"})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 SSE, got %d body=%s", rec.Code, rec.Body.String())
	}
	if roundCounter.Load() != 2 {
		t.Fatalf("expected 2 upstream rounds, got %d", roundCounter.Load())
	}

	// Verify Round 1 rewriting:
	// - Default DeepSeek persona stripped; latest_reminder kept in system.
	if sys, _ := round1Body["system"].(string); strings.Contains(sys, "深度求索") || !strings.Contains(sys, "Now is 2026") {
		t.Fatalf("unexpected rewritten system: %q", sys)
	}
	// - thinking.type enabled -> adaptive
	if th, ok := round1Body["thinking"].(map[string]any); !ok || th["type"] != "adaptive" {
		t.Fatalf("expected thinking.type=adaptive, got %#v", round1Body["thinking"])
	}
	// - deepseek_read_url converted to read_url tool.
	tools, _ := round1Body["tools"].([]any)
	if len(tools) != 1 || tools[0].(map[string]any)["name"] != "read_url" {
		t.Fatalf("expected read_url tool, got %#v", tools)
	}
	// - Stateless recall injected into previous user message, file_id expanded & missing file degraded gracefully.
	r1JSON, _ := json.Marshal(round1Body["messages"])
	r1Str := string(r1JSON)
	if !strings.Contains(r1Str, "Old body") {
		t.Fatalf("stateless m1. recall not restored into round 1 messages: %s", r1Str)
	}
	if !strings.Contains(r1Str, "attachment body content") || !strings.Contains(r1Str, "no longer available") {
		t.Fatalf("file expansion / graceful degradation missing in round 1 messages: %s", r1Str)
	}

	// Verify Round 2 received fetched page tool_result without <script>.
	r2JSON, _ := json.Marshal(round2Body["messages"])
	r2Str := string(r2JSON)
	if !strings.Contains(r2Str, "AIGW Docs") || !strings.Contains(r2Str, "VirtualKey verified.") || strings.Contains(r2Str, "evil()") {
		t.Fatalf("unexpected round 2 tool_result: %s", r2Str)
	}

	// Verify merged SSE output contains single message_start, deepseek_read_url, web_fetch_tool_result with m1.,
	// monotonic indices (0=thinking, 1=deepseek_read_url, 2=web_fetch_tool_result, 3=text),
	// accumulated usage (input=250, output=55), auto title, and single message_stop.
	sse := rec.Body.String()
	if strings.Count(sse, "event: message_start") != 1 || strings.Count(sse, "event: message_stop") != 1 {
		t.Fatalf("expected single message_start and message_stop, got:\n%s", sse)
	}
	for _, want := range []string{
		`"index":0`, `"index":1`, `"index":2`, `"index":3`,
		`"type":"deepseek_read_url"`,
		`"type":"web_fetch_tool_result"`,
		`"signature":"m1.`,
		`Summary: VirtualKey verified.`,
		`"input_tokens":250`,
		`"output_tokens":55`,
		`"title":"Read previous page"`,
	} {
		if !strings.Contains(sse, want) {
			t.Fatalf("SSE output missing %q:\n%s", want, sse)
		}
	}
}

func TestFetchPageSSRFBlocksLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "secret internal metadata")
	}))
	defer srv.Close()

	// Default AllowPrivateFetch=false must block loopback URLs.
	h := New(Options{DataPlaneURL: "http://127.0.0.1:10080"})
	if _, err := h.fetchPage(t.Context(), srv.URL); err == nil {
		t.Fatalf("expected SSRF block for loopback URL %s", srv.URL)
	}
}

func TestMessagesErrorHandlingPreAndPostStart(t *testing.T) {
	// Pre-start error returns HTTP JSON status (not 200 SSE).
	dpErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"deepseek-chat"}]}`)
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"message":"rate limit exceeded"}}`)
	}))
	defer dpErr.Close()

	h := New(Options{DataPlaneURL: dpErr.URL})
	req := httptest.NewRequest(http.MethodPost, "/deepseek-chat/anthropic/v1/messages", strings.NewReader(`{"model":"deepseek-chat","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+testVKA)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "rate limit exceeded") {
		t.Fatalf("expected 429 JSON pre-start error, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestASRAndTTSEndpoints(t *testing.T) {
	var ttsPayload map[string]any
	var hasAudioModels atomic.Bool

	dp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			if !hasAudioModels.Load() {
				_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"deepseek-chat"}]}`)
				return
			}
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"deepseek-chat"},{"id":"whisper-1"},{"id":"tts-1"}]}`)
			return
		}
		if r.URL.Path == "/v1/audio/speech" {
			_ = json.NewDecoder(r.Body).Decode(&ttsPayload)
			w.Header().Set("Content-Type", "audio/pcm")
			_, _ = w.Write([]byte{0x01, 0x02, 0x03, 0x04})
			return
		}
		if r.URL.Path == "/v1/audio/transcriptions" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"text":"transcribed ok"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer dp.Close()

	h := New(Options{DataPlaneURL: dp.URL})

	// 1. Without audio models -> 501
	req := httptest.NewRequest(http.MethodPost, "/deepseek-chat/v1/tools/tts", strings.NewReader(`{"text":"hello","voice_id":"stella"}`))
	req.Header.Set("Authorization", "Bearer "+testVKA)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 when no TTS model, got %d", rec.Code)
	}

	// 2. With audio models -> TTS strips markdown & maps stella -> nova
	hasAudioModels.Store(true)
	req = httptest.NewRequest(http.MethodPost, "/deepseek-chat/v1/tools/tts", strings.NewReader(`{"text":"## **Hello** [AIGW](https://example.com)","voice_id":"stella","filter_markdown":true}`))
	req.Header.Set("Authorization", "Bearer "+testVKA)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() != 4 {
		t.Fatalf("expected 200 PCM, got %d len=%d body=%s", rec.Code, rec.Body.Len(), rec.Body.String())
	}
	if ttsPayload["voice"] != "nova" || ttsPayload["input"] != "Hello AIGW" || ttsPayload["response_format"] != "pcm" {
		t.Fatalf("unexpected TTS upstream payload: %#v", ttsPayload)
	}

	// 3. ASR multipart upload forwards to /v1/audio/transcriptions
	var asrBuf bytes.Buffer
	mw := multipart.NewWriter(&asrBuf)
	fw, _ := mw.CreateFormFile("file", "clip.wav")
	_, _ = fw.Write([]byte("RIFF0000WAVE"))
	_ = mw.Close()
	req = httptest.NewRequest(http.MethodPost, "/deepseek-chat/v1/tools/asr", &asrBuf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+testVKA)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "transcribed ok") {
		t.Fatalf("expected 200 ASR, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestAutoTeamRouteResolutionAndMixedRouting(t *testing.T) {
	var allowPlatform atomic.Bool
	var lastMsgPath string

	dp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testVKA {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"message":"invalid virtual key"}}`)
			return
		}
		switch r.URL.Path {
		case "/teams/acme/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"team-deepseek-flash"},{"id":"shared-model"}]}`)
		case "/v1/models":
			if !allowPlatform.Load() {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":{"message":"no route match","code":"no_route"}}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"shared-model"},{"id":"platform-gpt-4o"}]}`)
		case "/teams/acme/v1/messages", "/v1/messages":
			lastMsgPath = r.URL.Path
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, strings.Join([]string{
				`event: message_start`,
				`data: {"type":"message_start","message":{"id":"msg_1","role":"assistant","usage":{"input_tokens":5,"output_tokens":0}}}`,
				``,
				`event: content_block_start`,
				`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
				``,
				`event: content_block_delta`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}`,
				``,
				`event: content_block_stop`,
				`data: {"type":"content_block_stop","index":0}`,
				``,
				`event: message_delta`,
				`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}`,
				``,
				`event: message_stop`,
				`data: {"type":"message_stop"}`,
				``,
			}, "\n")+"\n")
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":{"message":"no route match","code":"no_route"}}`)
		}
	}))
	defer dp.Close()

	h := New(Options{
		DataPlaneURL: dp.URL,
		TeamResolver: func(_ context.Context, keyID string) (string, bool) {
			if keyID == "vk_alpha001" {
				return "acme", true
			}
			return "", false
		},
	})

	// 1. Team-only BYOK setup (/v1 returns 404 no route match), NO X-AIGW-Team header or cookie:
	//    GET /deepseek-chat/models must succeed via /teams/acme/v1/models!
	req := httptest.NewRequest(http.MethodGet, "/deepseek-chat/models", nil)
	req.Header.Set("Authorization", "Bearer "+testVKA)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on team-only BYOK route without header/cookie, got %d body=%s", rec.Code, rec.Body.String())
	}
	var mResp struct {
		Data    []modelItem `json:"data"`
		Default string      `json:"default"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &mResp)
	if len(mResp.Data) != 2 || mResp.Default != "team-deepseek-flash" {
		t.Fatalf("unexpected team-only models: %+v", mResp)
	}

	//    POST /deepseek-chat/anthropic/v1/messages must automatically hit /teams/acme/v1/messages!
	msgReq := httptest.NewRequest(http.MethodPost, "/deepseek-chat/anthropic/v1/messages", strings.NewReader(`{"model":"deepseek-chat","messages":[{"role":"user","content":"hi"}]}`))
	msgReq.Header.Set("Authorization", "Bearer "+testVKA)
	msgRec := httptest.NewRecorder()
	h.ServeHTTP(msgRec, msgReq)
	if msgRec.Code != http.StatusOK || lastMsgPath != "/teams/acme/v1/messages" {
		t.Fatalf("expected 200 routed to /teams/acme/v1/messages, got %d path=%q body=%s", msgRec.Code, lastMsgPath, msgRec.Body.String())
	}

	// 2. Mixed team BYOK + platform shared: models merged & deduplicated; per-model prefix routing works!
	allowPlatform.Store(true)
	req = httptest.NewRequest(http.MethodGet, "/deepseek-chat/models", nil)
	req.Header.Set("Authorization", "Bearer "+testVKA)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("mixed models failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &mResp)
	if len(mResp.Data) != 3 {
		t.Fatalf("expected 3 merged unique models, got %+v", mResp.Data)
	}

	//    Picking platform-gpt-4o routes to /v1/messages; picking shared-model prefers team BYOK /teams/acme/v1/messages!
	msgReq = httptest.NewRequest(http.MethodPost, "/deepseek-chat/anthropic/v1/messages", strings.NewReader(`{"model":"deepseek-chat","messages":[{"role":"user","content":"hi"}]}`))
	msgReq.Header.Set("Authorization", "Bearer "+testVKA)
	msgReq.AddCookie(&http.Cookie{Name: ModelCookieName, Value: "platform-gpt-4o"})
	msgRec = httptest.NewRecorder()
	h.ServeHTTP(msgRec, msgReq)
	if msgRec.Code != http.StatusOK || lastMsgPath != "/v1/messages" {
		t.Fatalf("expected platform-gpt-4o to route to /v1/messages, got %d path=%q", msgRec.Code, lastMsgPath)
	}

	msgReq = httptest.NewRequest(http.MethodPost, "/deepseek-chat/anthropic/v1/messages", strings.NewReader(`{"model":"deepseek-chat","messages":[{"role":"user","content":"hi"}]}`))
	msgReq.Header.Set("Authorization", "Bearer "+testVKA)
	msgReq.AddCookie(&http.Cookie{Name: ModelCookieName, Value: "shared-model"})
	msgRec = httptest.NewRecorder()
	h.ServeHTTP(msgRec, msgReq)
	if msgRec.Code != http.StatusOK || lastMsgPath != "/teams/acme/v1/messages" {
		t.Fatalf("expected shared-model to prefer team BYOK /teams/acme/v1/messages, got %d path=%q", msgRec.Code, lastMsgPath)
	}

	// 3. Invalid VirtualKey returns 401 immediately (never masked by 404).
	allowPlatform.Store(false)
	badReq := httptest.NewRequest(http.MethodGet, "/deepseek-chat/models", nil)
	badReq.Header.Set("Authorization", "Bearer vk_alpha001.wrongsecret")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong secret, got %d body=%s", badRec.Code, badRec.Body.String())
	}
}
