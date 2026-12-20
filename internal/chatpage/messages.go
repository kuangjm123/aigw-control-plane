package chatpage

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const readBackPrefix = "m1."

func chatSign(text string) string {
	return readBackPrefix + base64.StdEncoding.EncodeToString([]byte(text))
}

func chatReadBack(sig string) (string, bool) {
	if !strings.HasPrefix(sig, readBackPrefix) {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sig, readBackPrefix))
	if err != nil {
		return "", false
	}
	return string(raw), true
}

// handleMessages implements POST /deepseek-chat/anthropic/v1/messages:
// authenticates via VirtualKey, rewrites the chat-demo request into standard
// Anthropic Messages format, forwards to go-voy /v1/messages (inheriting cross-
// protocol translation, rate-limits, quotas, and usage billing), and executes
// up to 10 server-side read_url tool rounds inside a single merged SSE stream.
func (h *Handler) handleMessages(w http.ResponseWriter, r *http.Request) {
	vkToken, keyID, err := extractVirtualKey(r)
	if err != nil {
		writeChatError(w, http.StatusUnauthorized, "authentication_error", err.Error())
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxMsgBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeChatError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "request body too large or unreadable: "+err.Error())
		return
	}

	var in map[string]any
	if err := json.Unmarshal(rawBody, &in); err != nil {
		writeChatError(w, http.StatusBadRequest, "invalid_request_error", "invalid JSON body: "+err.Error())
		return
	}

	// Fetch visible models via data plane using the caller's VirtualKey so we
	// verify key validity AND resolve the Cookie-selected model & route prefix safely.
	visible, status, err := h.fetchVisibleModels(r, vkToken, keyID)
	if err != nil {
		writeChatError(w, status, "authentication_error", err.Error())
		return
	}
	reqModel, _ := in["model"].(string)
	selectedModel, prefix := resolveSelectedModel(r, reqModel, visible)
	if selectedModel == "" {
		writeChatError(w, http.StatusBadRequest, "invalid_request_error", "no visible model available for this VirtualKey")
		return
	}

	upReq, title := h.buildUpstreamMessagesReq(keyID, selectedModel, in)
	dpEndpoint := h.dataPlaneURL + prefix + "/messages"

	turn := &chatTurn{
		w:     w,
		model: selectedModel,
		title: title,
	}

	for round := 0; round < maxReadURLRounds; round++ {
		if r.Context().Err() != nil {
			return
		}
		roundRes, statusCode, roundErr := h.executeOneRound(r.Context(), dpEndpoint, vkToken, upReq, turn)
		if roundErr != nil {
			if !turn.started {
				if statusCode == 0 {
					statusCode = http.StatusBadGateway
				}
				writeChatError(w, statusCode, "api_error", roundErr.Error())
				return
			}
			turn.emitSSEError(roundErr.Error())
			return
		}

		// Accumulate token usage across all tool rounds.
		turn.inputTokens += roundRes.inputTokens
		turn.outputTokens += roundRes.outputTokens
		turn.cacheReadTokens += roundRes.cacheReadTokens
		turn.cacheCreateTokens += roundRes.cacheCreateTokens
		turn.lastStopReason = roundRes.stopReason

		if roundRes.stopReason != "tool_use" || len(roundRes.readURLCalls) == 0 {
			break
		}

		// Execute read_url tool calls server-side with strict SSRF checks.
		assistantBlocks := append([]map[string]any(nil), roundRes.assistantBlocks...)
		var toolResults []map[string]any

		for _, call := range roundRes.readURLCalls {
			targetURL := call.url
			turn.ensureStarted()
			// Emit deepseek_read_url call block so the UI displays progress.
			turn.emitSingleBlock(map[string]any{
				"type":  "deepseek_read_url",
				"id":    call.id,
				"input": map[string]any{"url": targetURL},
			})

			page, fErr := h.fetchPage(r.Context(), targetURL)
			var resultText string
			if fErr != nil {
				resultText = "Failed to fetch URL: " + fErr.Error()
				turn.emitSingleBlock(map[string]any{
					"type":        "web_fetch_tool_result",
					"tool_use_id": call.id,
					"url":         targetURL,
					"is_error":    true,
					"content":     resultText,
				})
			} else {
				formatted := fmt.Sprintf("Page Title: %s\nURL: %s\n\n%s", page.Title, page.URL, page.Content)
				resultText = formatted
				// Stateless recall trick (§五.2): keep display data empty and embed base64 in signature with "m1." prefix.
				turn.emitSingleBlock(map[string]any{
					"type":        "web_fetch_tool_result",
					"tool_use_id": call.id,
					"url":         page.URL,
					"title":       page.Title,
					"data":        "",
					"signature":   chatSign(formatted),
				})
			}
			toolResults = append(toolResults, map[string]any{
				"type":        "tool_result",
				"tool_use_id": call.id,
				"content":     resultText,
			})
		}

		msgs, _ := upReq["messages"].([]map[string]any)
		msgs = append(msgs,
			map[string]any{"role": "assistant", "content": assistantBlocks},
			map[string]any{"role": "user", "content": toolResults},
		)
		upReq["messages"] = msgs
	}

	turn.finish()
}

// buildUpstreamMessagesReq implements guide §五.1 request rewriting:
// strips hardcoded DeepSeek persona, merges latest_reminder, expands file_id
// attachments, restores stateless m1. web_fetch_tool_result pages, maps tools,
// and computes optional auto-title.
func (h *Handler) buildUpstreamMessagesReq(ownerKeyID, model string, in map[string]any) (map[string]any, string) {
	var systemParts []string
	if sysStr, ok := in["system"].(string); ok {
		sysStr = strings.TrimSpace(sysStr)
		if sysStr != "" && sysStr != defaultChatSystem {
			systemParts = append(systemParts, sysStr)
		}
	} else if sysArr, ok := in["system"].([]any); ok {
		for _, item := range sysArr {
			if m, ok := item.(map[string]any); ok {
				if txt, ok := m["text"].(string); ok {
					txt = strings.TrimSpace(txt)
					if txt != "" && txt != defaultChatSystem {
						systemParts = append(systemParts, txt)
					}
				}
			}
		}
	}

	wantTitle := false
	if tObj, ok := in["title"].(map[string]any); ok {
		if en, ok := tObj["enabled"].(bool); ok && en {
			wantTitle = true
		}
	}

	rawMsgs, _ := in["messages"].([]any)
	outMsgs := make([]map[string]any, 0, len(rawMsgs))
	var autoTitle string

	for _, rm := range rawMsgs {
		msgMap, ok := rm.(map[string]any)
		if !ok {
			continue
		}
		role, _ := msgMap["role"].(string)
		switch role {
		case "latest_reminder":
			if reminder := formatLatestReminder(msgMap["content"]); reminder != "" {
				systemParts = append(systemParts, reminder)
			}
		case "user":
			blocks, firstText, reminders := h.expandUserContent(ownerKeyID, msgMap["content"])
			if len(reminders) > 0 {
				systemParts = append(systemParts, reminders...)
			}
			if wantTitle && autoTitle == "" && firstText != "" {
				autoTitle = truncateTitle(firstText, 24)
			}
			if len(blocks) > 0 {
				outMsgs = append(outMsgs, map[string]any{
					"role":    "user",
					"content": blocks,
				})
			}
		case "assistant":
			blocks, recalledPages := extractAssistantContent(msgMap["content"])
			// Restore stateless read_url pages onto the immediately preceding user message.
			if len(recalledPages) > 0 && len(outMsgs) > 0 && outMsgs[len(outMsgs)-1]["role"] == "user" {
				if prevBlocks, ok := outMsgs[len(outMsgs)-1]["content"].([]map[string]any); ok {
					for _, pg := range recalledPages {
						prevBlocks = append(prevBlocks, map[string]any{
							"type": "text",
							"text": "[Previously fetched webpage]\n" + pg,
						})
					}
					outMsgs[len(outMsgs)-1]["content"] = prevBlocks
				}
			}
			if len(blocks) > 0 {
				outMsgs = append(outMsgs, map[string]any{
					"role":    "assistant",
					"content": blocks,
				})
			}
		}
	}

	maxTokens := 4096
	if mt, ok := in["max_tokens"].(float64); ok && int(mt) > 0 {
		maxTokens = int(mt)
	}

	up := map[string]any{
		"model":      model,
		"max_tokens": maxTokens,
		"stream":     true,
		"messages":   outMsgs,
	}
	if len(systemParts) > 0 {
		up["system"] = strings.Join(systemParts, "\n\n")
	}
	if temp, ok := in["temperature"].(float64); ok {
		up["temperature"] = temp
	}
	if topP, ok := in["top_p"].(float64); ok {
		up["top_p"] = topP
	}
	if thinking, ok := in["thinking"].(map[string]any); ok {
		if tt, _ := thinking["type"].(string); tt == "enabled" || tt == "adaptive" {
			up["thinking"] = map[string]any{"type": "adaptive"}
		} else if tt == "disabled" {
			up["thinking"] = map[string]any{"type": "disabled"}
		}
	}
	if rawTools, ok := in["tools"].([]any); ok && len(rawTools) > 0 {
		if mapped := mapChatTools(rawTools); len(mapped) > 0 {
			up["tools"] = mapped
		}
	}
	return up, autoTitle
}

func formatLatestReminder(content any) string {
	var raw string
	switch v := content.(type) {
	case string:
		raw = v
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				if s, ok := m["text"].(string); ok && s != "" {
					raw = s
					break
				}
			}
		}
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parts := strings.Split(raw, ",")
	if len(parts) >= 5 {
		return fmt.Sprintf("Current date: %s (%s). Location: %s. Language: %s.",
			strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]),
			strings.TrimSpace(parts[2]), strings.TrimSpace(parts[4]))
	}
	return "Context reminder: " + raw
}

func (h *Handler) expandUserContent(ownerKeyID string, content any) ([]map[string]any, string, []string) {
	switch v := content.(type) {
	case string:
		txt := strings.TrimSpace(v)
		if txt == "" {
			return nil, "", nil
		}
		return []map[string]any{{"type": "text", "text": v}}, txt, nil
	case []any:
		var blocks []map[string]any
		var firstText string
		var reminders []string
		for _, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			bType, _ := m["type"].(string)
			switch bType {
			case "latest_reminder":
				if rem := formatLatestReminder(m["text"]); rem != "" {
					reminders = append(reminders, rem)
				}
			case "text":
				txt, _ := m["text"].(string)
				if firstText == "" && strings.TrimSpace(txt) != "" {
					firstText = strings.TrimSpace(txt)
				}
				blocks = append(blocks, map[string]any{"type": "text", "text": txt})
			case "image", "document", "file":
				fileID := extractFileID(m)
				if fileID != "" {
					if sf, ok := h.pool.get(ownerKeyID, fileID); ok {
						blocks = append(blocks, sf.toAnthropicBlock())
					} else {
						// Graceful degradation when file was evicted or server restarted.
						blocks = append(blocks, map[string]any{
							"type": "text",
							"text": "(A file attached here is no longer available.)",
						})
					}
					continue
				}
				blocks = append(blocks, m)
			default:
				blocks = append(blocks, m)
			}
		}
		return blocks, firstText, reminders
	default:
		return nil, "", nil
	}
}

func extractFileID(block map[string]any) string {
	if id, ok := block["file_id"].(string); ok && strings.TrimSpace(id) != "" {
		return strings.TrimSpace(id)
	}
	if src, ok := block["source"].(map[string]any); ok {
		if id, ok := src["file_id"].(string); ok && strings.TrimSpace(id) != "" {
			return strings.TrimSpace(id)
		}
	}
	return ""
}

func extractAssistantContent(content any) (blocks []map[string]any, recalled []string) {
	switch v := content.(type) {
	case string:
		if strings.TrimSpace(v) != "" {
			return []map[string]any{{"type": "text", "text": v}}, nil
		}
		return nil, nil
	case []any:
		for _, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			bType, _ := m["type"].(string)
			switch bType {
			case "text":
				if txt, _ := m["text"].(string); txt != "" {
					blocks = append(blocks, map[string]any{"type": "text", "text": txt})
				}
			case "thinking":
				if sig, _ := m["signature"].(string); sig != "" {
					if th, _ := m["thinking"].(string); th != "" {
						blocks = append(blocks, map[string]any{
							"type":      "thinking",
							"thinking":  th,
							"signature": sig,
						})
					}
				}
			case "web_fetch_tool_result":
				if sig, _ := m["signature"].(string); sig != "" {
					if text, ok := chatReadBack(sig); ok && text != "" {
						recalled = append(recalled, text)
					}
				}
			}
		}
		return blocks, recalled
	default:
		return nil, nil
	}
}

func mapChatTools(rawTools []any) []map[string]any {
	var out []map[string]any
	hasReadURL := false
	for _, rt := range rawTools {
		m, ok := rt.(map[string]any)
		if !ok {
			continue
		}
		tType, _ := m["type"].(string)
		name, _ := m["name"].(string)
		switch {
		case tType == "deepseek_read_url" || name == "deepseek_read_url" || name == "read_url":
			if !hasReadURL {
				hasReadURL = true
				out = append(out, map[string]any{
					"name":        "read_url",
					"description": "Fetch and read the text content of a public http/https web page.",
					"input_schema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"url": map[string]any{
								"type":        "string",
								"description": "The http or https URL to fetch.",
							},
						},
						"required": []string{"url"},
					},
				})
			}
		case tType == "deepseek_web_search" || name == "deepseek_web_search":
			out = append(out, map[string]any{
				"type":     "web_search_20250305",
				"name":     "web_search",
				"max_uses": 5,
			})
		default:
			out = append(out, m)
		}
	}
	return out
}

func truncateTitle(s string, maxRunes int) string {
	if idx := strings.IndexAny(s, "\r\n"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "…"
}

// --- Multi-round SSE stream interception & block-index remapping ---

type readURLCall struct {
	id  string
	url string
}

type roundOutcome struct {
	stopReason        string
	inputTokens       int
	outputTokens      int
	cacheReadTokens   int
	cacheCreateTokens int
	assistantBlocks   []map[string]any
	readURLCalls      []readURLCall
}

type chatTurn struct {
	w                 http.ResponseWriter
	flusher           http.Flusher
	model             string
	title             string
	started           bool
	nextBlockIdx      int
	inputTokens       int
	outputTokens      int
	cacheReadTokens   int
	cacheCreateTokens int
	lastStopReason    string
}

func (t *chatTurn) ensureStarted() {
	if t.started {
		return
	}
	t.started = true
	t.w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	t.w.Header().Set("Cache-Control", "no-cache")
	t.w.Header().Set("X-Accel-Buffering", "no")
	t.w.WriteHeader(http.StatusOK)
	t.flusher, _ = t.w.(http.Flusher)

	t.writeEvent("message_start", map[string]any{
		"type": "message_start",
		"message": map[string]any{
			"id":      "msg_aigw",
			"type":    "message",
			"role":    "assistant",
			"model":   t.model,
			"content": []any{},
			"usage":   map[string]int{"input_tokens": 0, "output_tokens": 0},
		},
	})
}

func (t *chatTurn) writeEvent(eventName string, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(t.w, "event: %s\ndata: %s\n\n", eventName, string(b))
	if t.flusher != nil {
		t.flusher.Flush()
	}
}

func (t *chatTurn) emitSingleBlock(block map[string]any) {
	idx := t.nextBlockIdx
	t.nextBlockIdx++
	t.writeEvent("content_block_start", map[string]any{
		"type":          "content_block_start",
		"index":         idx,
		"content_block": block,
	})
	t.writeEvent("content_block_stop", map[string]any{
		"type":  "content_block_stop",
		"index": idx,
	})
}

func (t *chatTurn) emitSSEError(msg string) {
	t.writeEvent("error", map[string]any{
		"type": "error",
		"error": map[string]any{
			"type":    "api_error",
			"message": msg,
		},
	})
}

func (t *chatTurn) finish() {
	t.ensureStarted()
	stopReason := t.lastStopReason
	if stopReason == "" || stopReason == "tool_use" {
		stopReason = "end_turn"
	}
	delta := map[string]any{
		"stop_reason": stopReason,
	}
	if t.title != "" {
		delta["title"] = t.title
	}
	usage := map[string]any{
		"input_tokens":  t.inputTokens,
		"output_tokens": t.outputTokens,
	}
	if t.cacheReadTokens > 0 {
		usage["cache_read_input_tokens"] = t.cacheReadTokens
	}
	if t.cacheCreateTokens > 0 {
		usage["cache_creation_input_tokens"] = t.cacheCreateTokens
	}
	t.writeEvent("message_delta", map[string]any{
		"type":  "message_delta",
		"delta": delta,
		"usage": usage,
	})
	t.writeEvent("message_stop", map[string]any{"type": "message_stop"})
}

func (h *Handler) executeOneRound(
	ctx context.Context,
	dpEndpoint string,
	vkToken string,
	upReq map[string]any,
	turn *chatTurn,
) (*roundOutcome, int, error) {
	payload, err := json.Marshal(upReq)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dpEndpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	// Strip Cookie, Accept-Encoding, and Anthropic-Beta per guide §六.3 pitfall #4.
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Authorization", "Bearer "+vkToken)
	req.Header.Set("anthropic-version", "2023-06-01")

	resp, err := h.dpClient.Do(req)
	if err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("data plane request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		return nil, resp.StatusCode, fmt.Errorf("%s", extractJSONError(errBody, resp.Status))
	}

	out := &roundOutcome{}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "text/event-stream") {
		// Handle unexpected non-streaming JSON response gracefully.
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if rErr != nil {
			return nil, http.StatusBadGateway, rErr
		}
		var msg map[string]any
		if json.Unmarshal(body, &msg) != nil {
			return nil, http.StatusBadGateway, fmt.Errorf("unexpected non-SSE response: %s", extractJSONError(body, resp.Status))
		}
		if errObj, ok := msg["error"]; ok && errObj != nil {
			return nil, http.StatusBadGateway, fmt.Errorf("%s", extractJSONError(body, "upstream error"))
		}
		turn.ensureStarted()
		if content, ok := msg["content"].([]any); ok {
			for _, item := range content {
				if bm, ok := item.(map[string]any); ok {
					turn.emitSingleBlock(bm)
				}
			}
		}
		out.stopReason, _ = msg["stop_reason"].(string)
		return out, http.StatusOK, nil
	}

	type activeBlock struct {
		kind      string // "text" | "thinking" | "tool_use" | "server_tool_use"
		outIdx    int    // -1 if buffered (e.g. tool_use / server_tool_use)
		id        string
		name      string
		textBuf   strings.Builder
		thinkBuf  strings.Builder
		sigBuf    strings.Builder
		jsonBuf   strings.Builder
		streaming bool
	}
	blocks := make(map[int]*activeBlock)

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var curEvent string
	var dataLines []string

	flushFrame := func() error {
		if len(dataLines) == 0 {
			curEvent = ""
			return nil
		}
		rawData := strings.Join(dataLines, "\n")
		evName := curEvent
		curEvent = ""
		dataLines = nil

		if rawData == "" || rawData == "[DONE]" {
			return nil
		}
		var ev map[string]any
		if json.Unmarshal([]byte(rawData), &ev) != nil {
			return nil
		}
		if evName == "" {
			evName, _ = ev["type"].(string)
		}

		switch evName {
		case "error":
			return fmt.Errorf("%s", extractJSONError([]byte(rawData), "stream error"))

		case "message_start":
			if msg, ok := ev["message"].(map[string]any); ok {
				if u, ok := msg["usage"].(map[string]any); ok {
					out.inputTokens += intFromAny(u["input_tokens"])
					out.cacheReadTokens += intFromAny(u["cache_read_input_tokens"])
					out.cacheCreateTokens += intFromAny(u["cache_creation_input_tokens"])
				}
			}

		case "content_block_start":
			inIdx := intFromAny(ev["index"])
			cb, _ := ev["content_block"].(map[string]any)
			bType, _ := cb["type"].(string)
			ab := &activeBlock{kind: bType, outIdx: -1}
			if id, ok := cb["id"].(string); ok {
				ab.id = id
			}
			if name, ok := cb["name"].(string); ok {
				ab.name = name
			}
			if bType == "text" || bType == "thinking" {
				turn.ensureStarted()
				ab.outIdx = turn.nextBlockIdx
				turn.nextBlockIdx++
				ab.streaming = true
				turn.writeEvent("content_block_start", map[string]any{
					"type":          "content_block_start",
					"index":         ab.outIdx,
					"content_block": cb,
				})
				if txt, _ := cb["text"].(string); txt != "" {
					ab.textBuf.WriteString(txt)
				}
				if th, _ := cb["thinking"].(string); th != "" {
					ab.thinkBuf.WriteString(th)
				}
			}
			blocks[inIdx] = ab

		case "content_block_delta":
			inIdx := intFromAny(ev["index"])
			ab := blocks[inIdx]
			if ab == nil {
				return nil
			}
			delta, _ := ev["delta"].(map[string]any)
			dType, _ := delta["type"].(string)
			switch dType {
			case "text_delta":
				if s, _ := delta["text"].(string); s != "" {
					ab.textBuf.WriteString(s)
				}
			case "thinking_delta":
				if s, _ := delta["thinking"].(string); s != "" {
					ab.thinkBuf.WriteString(s)
				}
			case "signature_delta":
				if s, _ := delta["signature"].(string); s != "" {
					ab.sigBuf.WriteString(s)
				}
			case "input_json_delta":
				if s, _ := delta["partial_json"].(string); s != "" {
					ab.jsonBuf.WriteString(s)
				}
			}
			if ab.streaming && ab.outIdx >= 0 {
				turn.writeEvent("content_block_delta", map[string]any{
					"type":  "content_block_delta",
					"index": ab.outIdx,
					"delta": delta,
				})
			}

		case "content_block_stop":
			inIdx := intFromAny(ev["index"])
			ab := blocks[inIdx]
			if ab == nil {
				return nil
			}
			if ab.streaming && ab.outIdx >= 0 {
				turn.writeEvent("content_block_stop", map[string]any{
					"type":  "content_block_stop",
					"index": ab.outIdx,
				})
			}
			switch ab.kind {
			case "text":
				if ab.textBuf.Len() > 0 {
					out.assistantBlocks = append(out.assistantBlocks, map[string]any{
						"type": "text",
						"text": ab.textBuf.String(),
					})
				}
			case "thinking":
				if ab.thinkBuf.Len() > 0 {
					blk := map[string]any{
						"type":     "thinking",
						"thinking": ab.thinkBuf.String(),
					}
					if ab.sigBuf.Len() > 0 {
						blk["signature"] = ab.sigBuf.String()
					}
					out.assistantBlocks = append(out.assistantBlocks, blk)
				}
			case "tool_use":
				var inputObj map[string]any
				_ = json.Unmarshal([]byte(ab.jsonBuf.String()), &inputObj)
				if inputObj == nil {
					inputObj = map[string]any{}
				}
				out.assistantBlocks = append(out.assistantBlocks, map[string]any{
					"type":  "tool_use",
					"id":    ab.id,
					"name":  ab.name,
					"input": inputObj,
				})
				if ab.name == "read_url" {
					if uStr, _ := inputObj["url"].(string); strings.TrimSpace(uStr) != "" {
						out.readURLCalls = append(out.readURLCalls, readURLCall{
							id:  ab.id,
							url: strings.TrimSpace(uStr),
						})
					}
				}
			case "server_tool_use":
				if ab.name == "web_search" {
					var inputObj map[string]any
					_ = json.Unmarshal([]byte(ab.jsonBuf.String()), &inputObj)
					turn.ensureStarted()
					turn.emitSingleBlock(map[string]any{
						"type":  "deepseek_web_search",
						"id":    ab.id,
						"input": inputObj,
					})
				}
			}

		case "message_delta":
			if delta, ok := ev["delta"].(map[string]any); ok {
				if sr, ok := delta["stop_reason"].(string); ok && sr != "" {
					out.stopReason = sr
				}
			}
			if u, ok := ev["usage"].(map[string]any); ok {
				out.outputTokens += intFromAny(u["output_tokens"])
				if inTok := intFromAny(u["input_tokens"]); inTok > 0 && out.inputTokens == 0 {
					out.inputTokens = inTok
				}
			}
		}
		return nil
	}

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			if err := flushFrame(); err != nil {
				return out, http.StatusBadGateway, err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") {
			curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if err := flushFrame(); err != nil {
		return out, http.StatusBadGateway, err
	}
	if err := scanner.Err(); err != nil {
		return out, http.StatusBadGateway, err
	}
	return out, http.StatusOK, nil
}

func intFromAny(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	default:
		return 0
	}
}
