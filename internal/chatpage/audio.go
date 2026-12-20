package chatpage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"regexp"
	"strings"
)

var (
	reCodeFence = regexp.MustCompile("(?s)```[^\\n]*\\n?(.*?)```")
	reMDLink    = regexp.MustCompile(`\[([^\]]+)\]\([^)]+\)`)
	reMDHeading = regexp.MustCompile(`(?m)^#{1,6}\s+`)
	reMDList    = regexp.MustCompile(`(?m)^\s*[-*+]\s+`)
	reMDInline  = regexp.MustCompile("[*_~`]+")
)

func stripMarkdownForTTS(s string) string {
	s = reCodeFence.ReplaceAllString(s, "$1")
	s = reMDLink.ReplaceAllString(s, "$1")
	s = reMDHeading.ReplaceAllString(s, "")
	s = reMDList.ReplaceAllString(s, "")
	s = reMDInline.ReplaceAllString(s, "")
	return strings.TrimSpace(s)
}

func mapTTSVoice(voiceID string) string {
	switch strings.ToLower(strings.TrimSpace(voiceID)) {
	case "stella":
		return "nova"
	case "tide":
		return "onyx"
	case "":
		return "nova"
	default:
		return strings.TrimSpace(voiceID)
	}
}

func findAudioModel(vis visibleModelsResult, keywords []string) (string, string) {
	for _, m := range vis.models {
		lo := strings.ToLower(m.ID)
		for _, kw := range keywords {
			if strings.Contains(lo, kw) {
				p := m.routePrefix
				if p == "" {
					p = vis.defaultPrefix
				}
				if p == "" {
					p = "/v1"
				}
				return m.ID, p
			}
		}
	}
	return "", ""
}

// handleASR implements POST /deepseek-chat/v1/tools/asr (30 MiB multipart limit),
// forwarding to go-voy /v1/audio/transcriptions with the caller's VirtualKey.
func (h *Handler) handleASR(w http.ResponseWriter, r *http.Request) {
	vkToken, keyID, err := extractVirtualKey(r)
	if err != nil {
		writeChatError(w, http.StatusUnauthorized, "authentication_error", err.Error())
		return
	}
	vis, status, err := h.fetchVisibleModels(r, vkToken, keyID)
	if err != nil {
		writeChatError(w, status, "authentication_error", err.Error())
		return
	}
	asrModel, prefix := findAudioModel(vis, []string{"whisper", "transcribe", "asr"})
	if asrModel == "" {
		writeChatError(w, http.StatusNotImplemented, "not_implemented", "no ASR model (e.g. whisper-1 / gpt-4o-transcribe) is enabled for this VirtualKey")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxASRBytes+(1<<20))
	if err := r.ParseMultipartForm(maxASRBytes); err != nil {
		writeChatError(w, http.StatusBadRequest, "invalid_request_error", "invalid multipart upload: "+err.Error())
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()
	file, header, err := r.FormFile("file")
	if err != nil {
		writeChatError(w, http.StatusBadRequest, "invalid_request_error", "multipart field 'file' is required")
		return
	}
	defer file.Close()

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("model", asrModel)
	_ = mw.WriteField("response_format", "json")
	fw, err := mw.CreateFormFile("file", sanitizeFilename(header.Filename))
	if err != nil {
		writeChatError(w, http.StatusInternalServerError, "api_error", err.Error())
		return
	}
	if _, err := io.Copy(fw, io.LimitReader(file, maxASRBytes)); err != nil {
		writeChatError(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	_ = mw.Close()

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, h.dataPlaneURL+prefix+"/audio/transcriptions", &buf)
	if err != nil {
		writeChatError(w, http.StatusInternalServerError, "api_error", err.Error())
		return
	}
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.Header.Set("Authorization", "Bearer "+vkToken)

	resp, err := h.dpClient.Do(upReq)
	if err != nil {
		writeChatError(w, http.StatusBadGateway, "upstream_error", fmt.Sprintf("asr forward failed: %v", err))
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

// handleTTS implements POST /deepseek-chat/v1/tools/tts, stripping Markdown when
// requested, mapping stella/tide voices, and streaming PCM audio from go-voy.
func (h *Handler) handleTTS(w http.ResponseWriter, r *http.Request) {
	vkToken, keyID, err := extractVirtualKey(r)
	if err != nil {
		writeChatError(w, http.StatusUnauthorized, "authentication_error", err.Error())
		return
	}
	vis, status, err := h.fetchVisibleModels(r, vkToken, keyID)
	if err != nil {
		writeChatError(w, status, "authentication_error", err.Error())
		return
	}
	ttsModel, prefix := findAudioModel(vis, []string{"tts", "speech"})
	if ttsModel == "" {
		writeChatError(w, http.StatusNotImplemented, "not_implemented", "no TTS model (e.g. tts-1 / gpt-4o-mini-tts) is enabled for this VirtualKey")
		return
	}

	var req struct {
		Text           string `json:"text"`
		VoiceID        string `json:"voice_id"`
		FilterMarkdown bool   `json:"filter_markdown"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
		writeChatError(w, http.StatusBadRequest, "invalid_request_error", "invalid JSON body")
		return
	}
	text := strings.TrimSpace(req.Text)
	if req.FilterMarkdown {
		text = stripMarkdownForTTS(text)
	}
	if text == "" {
		writeChatError(w, http.StatusBadRequest, "invalid_request_error", "text is required")
		return
	}

	payload, _ := json.Marshal(map[string]any{
		"model":           ttsModel,
		"input":           text,
		"voice":           mapTTSVoice(req.VoiceID),
		"response_format": "pcm",
	})
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, h.dataPlaneURL+prefix+"/audio/speech", bytes.NewReader(payload))
	if err != nil {
		writeChatError(w, http.StatusInternalServerError, "api_error", err.Error())
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("Authorization", "Bearer "+vkToken)

	resp, err := h.dpClient.Do(upReq)
	if err != nil {
		writeChatError(w, http.StatusBadGateway, "upstream_error", fmt.Sprintf("tts forward failed: %v", err))
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		writeChatError(w, resp.StatusCode, "upstream_error", extractJSONError(errBody, resp.Status))
		return
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "audio/pcm"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, resp.Body)
}
