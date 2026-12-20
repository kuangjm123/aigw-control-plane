package providerprobe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

var geminiMethodSuffixRe = regexp.MustCompile(`/models/[^/]+:(stream)?generateContent$`)

// stripKnownEndpoints strips full inference endpoint paths so users can paste
// either a base URL or a full endpoint URL (e.g. .../v1/chat/completions).
func stripKnownEndpoints(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	p := strings.TrimRight(u.Path, "/")
	p = geminiMethodSuffixRe.ReplaceAllString(p, "")
	for _, suffix := range []string{
		"/chat/completions",
		"/responses",
		"/v1/messages",
		"/messages",
		"/api/chat",
		"/api/tags",
		"/models",
	} {
		if strings.HasSuffix(strings.ToLower(p), suffix) {
			p = p[:len(p)-len(suffix)]
			break
		}
	}
	u.Path = strings.TrimRight(p, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/")
}

// DetectBase derives the canonical base URL for proto from an arbitrary user
// input URL (bare domain, /v1, or pasted full endpoint).
func DetectBase(raw string, proto Protocol) string {
	cleaned := stripKnownEndpoints(raw)
	if cleaned == "" {
		return ""
	}
	u, err := url.Parse(cleaned)
	if err != nil {
		return cleaned
	}
	p := strings.TrimRight(u.Path, "/")

	switch proto {
	case ProtoAnthropic:
		// Anthropic requests append /v1/messages automatically, so strip trailing /v1.
		if strings.HasSuffix(strings.ToLower(p), "/v1") {
			p = p[:len(p)-3]
		}
	case ProtoGemini:
		if p == "" {
			p = "/v1beta"
		} else if strings.EqualFold(p, "/v1") {
			p = "/v1beta"
		} else if strings.HasSuffix(strings.ToLower(p), "/v1") {
			p = p[:len(p)-3] + "/v1beta"
		}
	case ProtoOllama:
		if strings.HasSuffix(strings.ToLower(p), "/v1") {
			p = p[:len(p)-3]
		}
	case ProtoChat, ProtoResponses:
		if p == "" {
			p = "/v1"
		}
	}
	u.Path = strings.TrimRight(p, "/")
	return strings.TrimRight(u.String(), "/")
}

// Detect implements Flow 2:
//   - Mode A (len(req.DetectModels) == 0): concurrent protocol detection (25s).
//   - Mode B (len(req.DetectModels) > 0): Model × Protocol matrix detection (2m,
//     max 30 models, concurrency 8, 12s per probe).
func (p *Prober) Detect(ctx context.Context, draft Draft, req DetectRequest) (*DetectResult, error) {
	if !draft.HasAnyURL() {
		return nil, errors.New("at least one base_url is required for detection")
	}

	protos := protocolsToProbe(draft)
	bases := make(map[Protocol]string, len(protos))
	for _, proto := range protos {
		base := protocolBaseForDraft(draft, proto)
		if base == "" {
			continue
		}
		if err := p.ValidateURL(base); err != nil {
			return nil, fmt.Errorf("protocol %s URL blocked: %w", proto, err)
		}
		bases[proto] = base
	}
	if len(bases) == 0 {
		return nil, errors.New("no valid protocol base URLs to probe")
	}

	if len(req.DetectModels) > 0 {
		return p.detectMatrix(ctx, draft, protos, bases, req.DetectModels)
	}
	return p.detectAPIs(ctx, draft, protos, bases, req)
}

func protocolsToProbe(draft Draft) []Protocol {
	protos := append([]Protocol(nil), CoreProtocols...)
	if APIStyleToProtocol(draft.APIStyle) == ProtoOllama || strings.TrimSpace(draft.OllamaURL) != "" {
		protos = append(protos, ProtoOllama)
	}
	return protos
}

func protocolBaseForDraft(draft Draft, proto Protocol) string {
	var explicit string
	switch proto {
	case ProtoChat:
		explicit = strings.TrimSpace(draft.ChatURL)
	case ProtoResponses:
		explicit = strings.TrimSpace(draft.ResponsesURL)
	case ProtoAnthropic:
		explicit = strings.TrimSpace(draft.AnthropicURL)
	case ProtoGemini:
		explicit = strings.TrimSpace(draft.GeminiURL)
	case ProtoOllama:
		explicit = strings.TrimSpace(draft.OllamaURL)
	}
	if explicit != "" {
		return DetectBase(explicit, proto)
	}
	if strings.TrimSpace(draft.BaseURL) != "" {
		return DetectBase(draft.BaseURL, proto)
	}
	// Fallback: derive from any other provided protocol URL.
	for _, other := range []string{draft.ChatURL, draft.ResponsesURL, draft.AnthropicURL, draft.GeminiURL, draft.OllamaURL} {
		if strings.TrimSpace(other) != "" {
			return DetectBase(other, proto)
		}
	}
	return ""
}

// detectAPIs implements Mode A: 4 protocols concurrently, total timeout 25s.
func (p *Prober) detectAPIs(
	ctx context.Context,
	draft Draft,
	protos []Protocol,
	bases map[Protocol]string,
	req DetectRequest,
) (*DetectResult, error) {
	tCtx, cancel := context.WithTimeout(ctx, detectTotalTimeout)
	defer cancel()
	tCtx, _ = withUnreached(tCtx)

	// Build candidate model pool: explicit model -> picked -> cached -> temporary /models fetch.
	var pool []string
	if m := strings.TrimSpace(req.Model); m != "" {
		pool = []string{m}
	} else if picked := DedupeStrings(req.Picked); len(picked) > 0 {
		if len(picked) > DetectMaxModels {
			picked = picked[:DetectMaxModels]
		}
		pool = picked
	} else if cached := DedupeStrings(req.CachedModels); len(cached) > 0 {
		pool = cached
	} else {
		// Side-effect-free quick fetch of /models to pick a real model ID.
		lCtx, lCancel := context.WithTimeout(tCtx, 6*time.Second)
		if lr, err := p.ListModels(lCtx, draft); err == nil && lr != nil {
			for _, m := range lr.Models {
				pool = append(pool, m.ID)
			}
		}
		lCancel()
	}

	results := make([]Detection, len(protos))
	var wg sync.WaitGroup
	for i, proto := range protos {
		base, ok := bases[proto]
		if !ok {
			continue
		}
		chosen := selectModelForProtocol(pool, proto)
		wg.Add(1)
		go func(idx int, pr Protocol, b, modelID string) {
			defer wg.Done()
			if modelID == "" {
				results[idx] = Detection{
					Protocol: pr,
					APIStyle: ProtocolToAPIStyle(pr),
					Base:     b,
					OK:       false,
					Error:    "no model available to probe (fetch or enter a model ID first)",
				}
				return
			}
			pCtx, pCancel := context.WithTimeout(tCtx, detectPerProbeWait)
			defer pCancel()
			results[idx] = p.probeRetried(pCtx, draft, pr, b, modelID)
		}(i, proto, base, chosen)
	}
	wg.Wait()

	return &DetectResult{Results: results}, nil
}

// detectMatrix implements Mode B: Model × Protocol matrix, total timeout 2m,
// capped at 30 models, concurrency semaphore 8, per-probe timeout 12s.
func (p *Prober) detectMatrix(
	ctx context.Context,
	draft Draft,
	protos []Protocol,
	bases map[Protocol]string,
	rawModels []string,
) (*DetectResult, error) {
	models := DedupeStrings(rawModels)
	if len(models) > DetectMaxModels {
		models = models[:DetectMaxModels]
	}

	tCtx, cancel := context.WithTimeout(ctx, detectMatrixTimeout)
	defer cancel()
	tCtx, _ = withUnreached(tCtx)

	matrix := make([]ModelDetection, len(models))
	for i, m := range models {
		matrix[i] = ModelDetection{
			Model:   m,
			Results: make([]Detection, len(protos)),
		}
	}

	sem := make(chan struct{}, detectConcurrency)
	var wg sync.WaitGroup

	for mi, modelID := range models {
		for pi, proto := range protos {
			base := bases[proto]
			if IsImageOrMediaModel(modelID) {
				matrix[mi].Results[pi] = Detection{
					Protocol: proto,
					APIStyle: ProtocolToAPIStyle(proto),
					Model:    modelID,
					Base:     base,
					OK:       false,
					Error:    "skipped: image/media model (test in Images API)",
				}
				continue
			}

			wg.Add(1)
			go func(mIdx, pIdx int, pr Protocol, b, mid string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-tCtx.Done():
					matrix[mIdx].Results[pIdx] = Detection{
						Protocol: pr,
						APIStyle: ProtocolToAPIStyle(pr),
						Model:    mid,
						Base:     b,
						OK:       false,
						Error:    "not asked: out of time",
					}
					return
				}
				if tCtx.Err() != nil {
					matrix[mIdx].Results[pIdx] = Detection{
						Protocol: pr,
						APIStyle: ProtocolToAPIStyle(pr),
						Model:    mid,
						Base:     b,
						OK:       false,
						Error:    "not asked: out of time",
					}
					return
				}
				pCtx, pCancel := context.WithTimeout(tCtx, detectPerProbeWait)
				defer pCancel()
				matrix[mIdx].Results[pIdx] = p.probeRetried(pCtx, draft, pr, b, mid)
			}(mi, pi, proto, base, modelID)
		}
	}
	wg.Wait()

	// Summarize each protocol by its first successful detection (or first failure).
	summary := make([]Detection, len(protos))
	for pi, proto := range protos {
		var chosen *Detection
		for mi := range matrix {
			d := matrix[mi].Results[pi]
			if d.OK {
				cp := d
				chosen = &cp
				break
			}
			if chosen == nil {
				cp := d
				chosen = &cp
			}
		}
		if chosen != nil {
			summary[pi] = *chosen
		} else {
			summary[pi] = Detection{
				Protocol: proto,
				APIStyle: ProtocolToAPIStyle(proto),
				Base:     bases[proto],
			}
		}
	}

	return &DetectResult{
		Results: summary,
		Models:  matrix,
	}, nil
}

// selectModelForProtocol picks the most representative model for proto from pool.
func selectModelForProtocol(pool []string, proto Protocol) string {
	if len(pool) == 0 {
		return ""
	}
	var chatPool []string
	var retrievalPool []string
	for _, m := range pool {
		if IsImageOrMediaModel(m) {
			continue
		}
		if IsRetrievalModel(m) {
			retrievalPool = append(retrievalPool, m)
			continue
		}
		chatPool = append(chatPool, m)
	}
	if len(chatPool) == 0 {
		if proto == ProtoChat && len(retrievalPool) > 0 {
			return retrievalPool[0]
		}
		return pool[0]
	}

	match := func(pred func(lo string) bool) string {
		for _, m := range chatPool {
			if pred(strings.ToLower(m)) {
				return m
			}
		}
		return ""
	}

	switch proto {
	case ProtoAnthropic:
		if m := match(func(lo string) bool { return strings.Contains(lo, "claude") }); m != "" {
			return m
		}
	case ProtoResponses:
		if m := match(func(lo string) bool {
			return strings.Contains(lo, "gpt-") || strings.HasPrefix(lo, "o1") ||
				strings.HasPrefix(lo, "o3") || strings.HasPrefix(lo, "o4") ||
				strings.Contains(lo, "chatgpt")
		}); m != "" {
			return m
		}
	case ProtoGemini:
		if m := match(func(lo string) bool { return strings.Contains(lo, "gemini") }); m != "" {
			return m
		}
	case ProtoChat:
		if m := match(func(lo string) bool { return !strings.Contains(lo, "claude") }); m != "" {
			return m
		}
	}
	return chatPool[0]
}

type probeOpts struct {
	useMaxCompletionTokens bool
	forceStream            bool
}

// probeRetried runs a minimal inference probe with the 3 guide-prescribed
// lightweight retries:
//  1. 404 without version segment on chat/responses -> retry with /v1 and set V1
//  2. 400 token-parameter mismatch -> toggle max_tokens / max_completion_tokens
//  3. 400/422 requiring stream -> retry with stream:true (with SSE first-token check)
func (p *Prober) probeRetried(ctx context.Context, draft Draft, proto Protocol, base, model string) Detection {
	opts := probeOpts{
		useMaxCompletionTokens: shouldPreferMaxCompletionTokens(base, model),
	}
	det := p.probeOnce(ctx, draft, proto, base, model, opts)
	if det.OK {
		return det
	}

	// Retry 1: Missing /v1 on Chat or Responses returning 404.
	var v1Fix string
	if det.Status == http.StatusNotFound && (proto == ProtoChat || proto == ProtoResponses) {
		if u, err := url.Parse(base); err == nil && !hasVersionSegment(splitPath(u.Path)) {
			v1Base := strings.TrimRight(base, "/") + "/v1"
			if p.ValidateURL(v1Base) == nil {
				r := p.probeOnce(ctx, draft, proto, v1Base, model, opts)
				if r.OK {
					r.V1 = v1Base
					return r
				}
				if r.Status != http.StatusNotFound && r.Status > 0 {
					det = r
					base = v1Base
					v1Fix = v1Base
				}
			}
		}
	}

	// Retry 2: Token parameter mismatch on Chat (400).
	if !det.OK && det.Status == http.StatusBadRequest && proto == ProtoChat {
		errLo := strings.ToLower(det.Error)
		if strings.Contains(errLo, "max_completion_tokens") && !opts.useMaxCompletionTokens {
			opts.useMaxCompletionTokens = true
			r := p.probeOnce(ctx, draft, proto, base, model, opts)
			if r.OK {
				r.V1 = v1Fix
				return r
			}
			det = r
		} else if strings.Contains(errLo, "max_tokens") && opts.useMaxCompletionTokens {
			opts.useMaxCompletionTokens = false
			r := p.probeOnce(ctx, draft, proto, base, model, opts)
			if r.OK {
				r.V1 = v1Fix
				return r
			}
			det = r
		}
	}

	// Retry 3: Forced stream requirement (400 / 422).
	if !det.OK && (det.Status == http.StatusBadRequest || det.Status == http.StatusUnprocessableEntity) && !opts.forceStream {
		errLo := strings.ToLower(det.Error)
		if strings.Contains(errLo, "stream") &&
			(strings.Contains(errLo, "true") || strings.Contains(errLo, "must") || strings.Contains(errLo, "required") || strings.Contains(errLo, "only")) {
			opts.forceStream = true
			r := p.probeOnce(ctx, draft, proto, base, model, opts)
			if r.OK {
				r.V1 = v1Fix
				return r
			}
			det = r
		}
	}

	return det
}

func shouldPreferMaxCompletionTokens(base, model string) bool {
	loBase := strings.ToLower(base)
	loModel := strings.ToLower(model)
	if strings.HasPrefix(loModel, "o1") || strings.HasPrefix(loModel, "o3") || strings.HasPrefix(loModel, "o4") || strings.HasPrefix(loModel, "gpt-5") {
		return true
	}
	return strings.Contains(loBase, "api.openai.com") || strings.Contains(loBase, ".openai.azure.com")
}

func (p *Prober) probeOnce(ctx context.Context, draft Draft, proto Protocol, base, model string, opts probeOpts) Detection {
	start := time.Now()
	det := Detection{
		Protocol: proto,
		APIStyle: ProtocolToAPIStyle(proto),
		Model:    model,
		Base:     base,
	}

	endpoint, payload, err := buildTinyProbeRequest(proto, base, model, opts)
	if err != nil {
		det.Error = err.Error()
		return det
	}
	if err := p.ValidateURL(endpoint); err != nil {
		det.Error = err.Error()
		return det
	}
	if reason, dead := unreachedFrom(ctx).check(endpoint); dead {
		det.Error = reason
		return det
	}

	key := FirstKey(draft.APIKey)
	client := p.httpClient(draft.InsecureTLS)

	doAttempt := func(am authMode) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		if opts.forceStream {
			req.Header.Set("Accept", "text/event-stream")
		} else {
			req.Header.Set("Accept", "application/json")
		}
		switch proto {
		case ProtoGemini:
			if key != "" {
				req.Header.Set("x-goog-api-key", key)
			}
		case ProtoAnthropic:
			applyAuthHeaders(req, key, am, true)
		default:
			if key != "" {
				req.Header.Set("Authorization", "Bearer "+key)
			}
		}
		applyUserHeaders(req, draft.Headers)
		return client.Do(req)
	}

	initMode := authBearer
	if proto == ProtoAnthropic {
		initMode = authBoth
	}
	resp, err := doAttempt(initMode)
	if err != nil {
		unreachedFrom(ctx).markIfNetworkError(endpoint, err)
		det.LatencyMs = time.Since(start).Milliseconds()
		det.Error = compactError(err)
		return det
	}

	// Anthropic dual-header fallback on 401/403.
	if proto == ProtoAnthropic && key != "" && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
		_ = resp.Body.Close()
		for _, fallbackMode := range []authMode{authXAPI, authBearer} {
			r2, err2 := doAttempt(fallbackMode)
			if err2 != nil {
				unreachedFrom(ctx).markIfNetworkError(endpoint, err2)
				det.LatencyMs = time.Since(start).Milliseconds()
				det.Error = compactError(err2)
				return det
			}
			resp = r2
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				break
			}
			if fallbackMode == authXAPI && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
				_ = resp.Body.Close()
				continue
			}
			break
		}
	}
	defer resp.Body.Close()

	det.Status = resp.StatusCode
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := readBounded(resp.Body)
		det.LatencyMs = time.Since(start).Milliseconds()
		det.Error = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, extractErrorSnippet(body))
		return det
	}

	// Streaming "fake 200" check: verify first valid token/event or detect in-stream error.
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if opts.forceStream || strings.Contains(ct, "text/event-stream") {
		if sErr := verifyStreamBody(resp); sErr != nil {
			det.LatencyMs = time.Since(start).Milliseconds()
			det.Error = sErr.Error()
			return det
		}
		det.LatencyMs = time.Since(start).Milliseconds()
		det.OK = true
		return det
	}

	body, rErr := readBounded(resp.Body)
	det.LatencyMs = time.Since(start).Milliseconds()
	if rErr != nil {
		det.Error = compactError(rErr)
		return det
	}
	if errMsg := detectJSONErrorEnvelope(body); errMsg != "" {
		det.Error = errMsg
		return det
	}

	det.OK = true
	return det
}

func buildTinyProbeRequest(proto Protocol, base, model string, opts probeOpts) (string, []byte, error) {
	b := strings.TrimRight(base, "/")

	// Retrieval models probed on chat protocol use /embeddings or /rerank.
	if proto == ProtoChat && IsRetrievalModel(model) {
		lo := strings.ToLower(model)
		if strings.Contains(lo, "rerank") {
			body, err := json.Marshal(map[string]any{
				"model":     model,
				"query":     "hi",
				"documents": []string{"hi"},
			})
			return b + "/rerank", body, err
		}
		body, err := json.Marshal(map[string]any{
			"model": model,
			"input": "hi",
		})
		return b + "/embeddings", body, err
	}

	switch proto {
	case ProtoChat:
		m := map[string]any{
			"model": model,
			"messages": []map[string]string{
				{"role": "user", "content": "hi"},
			},
		}
		if opts.useMaxCompletionTokens {
			m["max_completion_tokens"] = 16
		} else {
			m["max_tokens"] = 16
		}
		if opts.forceStream {
			m["stream"] = true
		}
		body, err := json.Marshal(m)
		return b + "/chat/completions", body, err

	case ProtoResponses:
		m := map[string]any{
			"model": model,
			"input": []map[string]any{
				{
					"type": "message",
					"role": "user",
					"content": []map[string]string{
						{"type": "input_text", "text": "hi"},
					},
				},
			},
			"max_output_tokens": 16,
		}
		if opts.forceStream {
			m["stream"] = true
		}
		body, err := json.Marshal(m)
		return b + "/responses", body, err

	case ProtoAnthropic:
		m := map[string]any{
			"model":      model,
			"max_tokens": 16,
			"messages": []map[string]string{
				{"role": "user", "content": "hi"},
			},
		}
		if opts.forceStream {
			m["stream"] = true
		}
		body, err := json.Marshal(m)
		return b + "/v1/messages", body, err

	case ProtoGemini:
		m := map[string]any{
			"contents": []map[string]any{
				{
					"role":  "user",
					"parts": []map[string]string{{"text": "hi"}},
				},
			},
			"generationConfig": map[string]any{
				"maxOutputTokens": 16,
			},
		}
		body, err := json.Marshal(m)
		action := ":generateContent"
		if opts.forceStream {
			action = ":streamGenerateContent?alt=sse"
		}
		return fmt.Sprintf("%s/models/%s%s", b, url.PathEscape(model), action), body, err

	case ProtoOllama:
		m := map[string]any{
			"model": model,
			"messages": []map[string]string{
				{"role": "user", "content": "hi"},
			},
			"stream":  opts.forceStream,
			"options": map[string]int{"num_predict": 16},
		}
		body, err := json.Marshal(m)
		return b + "/api/chat", body, err

	default:
		return "", nil, fmt.Errorf("unsupported protocol %q", proto)
	}
}

// verifyStreamBody reads SSE lines until the first valid content/event arrives
// or an in-stream error payload is detected, closing early to avoid wasting tokens.
func verifyStreamBody(resp *http.Response) error {
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	sawErrorEvent := false
	linesRead := 0

	for scanner.Scan() {
		linesRead++
		if linesRead > 256 {
			return errors.New("stream produced no content within first 256 lines")
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") {
			ev := strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			if strings.EqualFold(ev, "error") {
				sawErrorEvent = true
			}
			continue
		}
		data := line
		if strings.HasPrefix(line, "data:") {
			data = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		}
		if data == "" {
			continue
		}
		if data == "[DONE]" {
			return errors.New("stream ended with [DONE] before yielding content")
		}
		if sawErrorEvent {
			return fmt.Errorf("stream error: %s", extractErrorSnippet([]byte(data)))
		}
		if errMsg := detectJSONErrorEnvelope([]byte(data)); errMsg != "" {
			return fmt.Errorf("stream error: %s", errMsg)
		}
		if hasStreamContent([]byte(data)) {
			return nil
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("stream read error: %w", err)
	}
	return errors.New("stream closed before yielding content")
}

// detectJSONErrorEnvelope catches relays that return HTTP 200 with a JSON
// {"error": ...} body or type == "error".
func detectJSONErrorEnvelope(body []byte) string {
	var env map[string]any
	if json.Unmarshal(body, &env) != nil {
		return ""
	}
	if e, ok := env["error"]; ok && e != nil {
		if s, ok := e.(string); ok && strings.TrimSpace(s) == "" {
			return ""
		}
		return extractErrorSnippet(body)
	}
	if t, ok := env["type"].(string); ok && strings.EqualFold(t, "error") {
		return extractErrorSnippet(body)
	}
	return ""
}

// hasStreamContent checks whether a single SSE JSON event contains any valid
// model output (OpenAI Chat delta, Responses output delta, Anthropic content/
// message delta, Gemini candidate part, or Ollama message chunk).
func hasStreamContent(data []byte) bool {
	var obj map[string]any
	if json.Unmarshal(data, &obj) != nil {
		return false
	}
	// OpenAI Chat Completions: choices[].delta (content, reasoning_content, tool_calls) or choices[].text
	if choices, ok := obj["choices"].([]any); ok && len(choices) > 0 {
		for _, ch := range choices {
			cm, ok := ch.(map[string]any)
			if !ok {
				continue
			}
			if d, ok := cm["delta"].(map[string]any); ok {
				for _, k := range []string{"content", "reasoning_content", "reasoning", "tool_calls"} {
					if v, exists := d[k]; exists && v != nil {
						if s, ok := v.(string); ok {
							if s != "" {
								return true
							}
						} else {
							return true
						}
					}
				}
			}
			if txt, ok := cm["text"].(string); ok && txt != "" {
				return true
			}
		}
	}
	// OpenAI Responses & Anthropic SSE events
	if t, ok := obj["type"].(string); ok {
		switch t {
		case "response.output_text.delta", "response.reasoning_summary_text.delta",
			"response.function_call_arguments.delta", "response.completed",
			"content_block_delta", "message_delta":
			return true
		}
	}
	if d, ok := obj["delta"].(map[string]any); ok {
		for _, k := range []string{"text", "thinking", "partial_json"} {
			if s, ok := d[k].(string); ok && s != "" {
				return true
			}
		}
	}
	// Gemini candidates[].content.parts[]
	if cands, ok := obj["candidates"].([]any); ok && len(cands) > 0 {
		return true
	}
	// Ollama streaming chunk
	if msg, ok := obj["message"].(map[string]any); ok {
		if s, ok := msg["content"].(string); ok && s != "" {
			return true
		}
	}
	return false
}
