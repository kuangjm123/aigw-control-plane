// Package providerprobe implements side-effect-free upstream AI provider model
// listing, protocol & model availability probing, and live catalog caching.
package providerprobe

import (
	"slices"
	"strings"
	"time"

	"go-voy/pkg/controlplane/pricing"
)

// Protocol identifies a canonical upstream AI wire protocol.
type Protocol string

const (
	ProtoChat      Protocol = "chat"
	ProtoResponses Protocol = "responses"
	ProtoAnthropic Protocol = "anthropic"
	ProtoGemini    Protocol = "gemini"
	ProtoOllama    Protocol = "ollama"
)

// CoreProtocols are the 4 standard cloud protocols probed by default.
var CoreProtocols = []Protocol{
	ProtoChat,
	ProtoResponses,
	ProtoAnthropic,
	ProtoGemini,
}

// ProtocolToAPIStyle maps a short probe protocol name to the control-plane API style enum.
func ProtocolToAPIStyle(p Protocol) string {
	switch p {
	case ProtoResponses:
		return "API_STYLE_OPENAI_RESPONSES"
	case ProtoAnthropic:
		return "API_STYLE_ANTHROPIC_MESSAGES"
	case ProtoGemini:
		return "API_STYLE_GEMINI"
	case ProtoOllama:
		return "API_STYLE_OLLAMA"
	default:
		return "API_STYLE_OPENAI_CHAT_COMPLETIONS"
	}
}

// APIStyleToProtocol maps a control-plane API style enum to a short probe protocol.
func APIStyleToProtocol(style string) Protocol {
	switch strings.ToUpper(strings.TrimSpace(style)) {
	case "API_STYLE_OPENAI_RESPONSES":
		return ProtoResponses
	case "API_STYLE_ANTHROPIC_MESSAGES":
		return ProtoAnthropic
	case "API_STYLE_GEMINI":
		return ProtoGemini
	case "API_STYLE_OLLAMA":
		return ProtoOllama
	default:
		return ProtoChat
	}
}

// Draft is an ephemeral in-memory provider configuration constructed from an
// unsaved UI form or an existing stored provider. It is never persisted.
type Draft struct {
	ID           string            `json:"id,omitempty"`
	ProviderType string            `json:"provider_type,omitempty"`
	BaseURL      string            `json:"base_url,omitempty"`
	APIStyle     string            `json:"api_style,omitempty"`
	ModelsURL    string            `json:"models_url,omitempty"`
	ChatURL      string            `json:"chat_url,omitempty"`
	ResponsesURL string            `json:"responses_url,omitempty"`
	AnthropicURL string            `json:"anthropic_url,omitempty"`
	GeminiURL    string            `json:"gemini_url,omitempty"`
	OllamaURL    string            `json:"ollama_url,omitempty"`
	APIKey       string            `json:"api_key,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	InsecureTLS  bool              `json:"insecure_tls,omitempty"`
}

// FirstKey extracts the first non-empty API key when a user pastes multiple
// newline- or comma-separated keys into the draft input.
func FirstKey(raw string) string {
	for _, line := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ','
	}) {
		k := strings.TrimSpace(line)
		if k != "" {
			return k
		}
	}
	return ""
}

// HasAnyURL reports whether the draft specifies at least one base or models URL
// across all supported protocols (including Gemini and Ollama).
func (d Draft) HasAnyURL() bool {
	return strings.TrimSpace(d.BaseURL) != "" ||
		strings.TrimSpace(d.ModelsURL) != "" ||
		strings.TrimSpace(d.ChatURL) != "" ||
		strings.TrimSpace(d.ResponsesURL) != "" ||
		strings.TrimSpace(d.AnthropicURL) != "" ||
		strings.TrimSpace(d.GeminiURL) != "" ||
		strings.TrimSpace(d.OllamaURL) != ""
}

// ModelEntry represents one discovered upstream model (with optional upstream pricing).
type ModelEntry struct {
	ID      string         `json:"id"`
	Name    string         `json:"name,omitempty"`
	Pricing *pricing.Price `json:"pricing,omitempty"`
}

// ListResult is the output of Flow 1 (manual model list fetch) and Flow 3 (post-save fetch).
type ListResult struct {
	Models    []ModelEntry            `json:"models"`
	Retrieval int                     `json:"retrieval"`
	BySide    map[string][]ModelEntry `json:"-"`
	DeadSides []string                `json:"-"`
	SourceURL string                  `json:"source_url,omitempty"`
}

// Detection holds the probe outcome for a single (protocol, model) attempt.
type Detection struct {
	Protocol  Protocol `json:"protocol"`
	APIStyle  string   `json:"api_style"`
	Model     string   `json:"model,omitempty"`
	Base      string   `json:"base"`
	V1        string   `json:"v1,omitempty"`
	OK        bool     `json:"ok"`
	Status    int      `json:"status,omitempty"`
	Error     string   `json:"error,omitempty"`
	LatencyMs int64    `json:"ms"`
}

// ModelDetection holds per-protocol probe results for a single model (Mode B matrix).
type ModelDetection struct {
	Model   string      `json:"model"`
	Results []Detection `json:"results"`
}

// DetectRequest controls Mode A (single protocol detection) vs Mode B (per-model matrix).
type DetectRequest struct {
	Model        string   `json:"model,omitempty"`
	Picked       []string `json:"picked,omitempty"`
	DetectModels []string `json:"detect_models,omitempty"`
	CachedModels []string `json:"-"`
}

// DetectResult is the output of Flow 2 (manual protocol & availability detection).
type DetectResult struct {
	Results []Detection      `json:"results"`
	Models  []ModelDetection `json:"models,omitempty"`
}

// LiveSnapshot is the cached live model catalog for one persisted provider.
type LiveSnapshot struct {
	Models      []ModelEntry
	Retrieval   int
	BySide      map[string][]ModelEntry
	FetchedAt   time.Time
	LastAttempt time.Time
	LastError   string
}

// IsRetrievalModel identifies embedding / rerank models that are counted
// separately rather than listed as chat models.
func IsRetrievalModel(id string) bool {
	lo := strings.ToLower(strings.TrimSpace(id))
	if lo == "" {
		return false
	}
	for _, kw := range []string{
		"embedding", "embed-", "-embed", "text-embedding",
		"rerank", "bge-reranker", "bge-m3", "bge-large", "bge-base",
		"jina-embeddings", "voyage-", "embed-english", "embed-multilingual",
	} {
		if strings.Contains(lo, kw) {
			return true
		}
	}
	return false
}

// IsImageOrMediaModel identifies image, video, speech, or transcription models
// that should not be probed via chat completion endpoints.
func IsImageOrMediaModel(id string) bool {
	lo := strings.ToLower(strings.TrimSpace(id))
	if lo == "" {
		return false
	}
	for _, kw := range []string{
		"dall-e", "gpt-image", "imagen", "veo-", "veo/", "sora",
		"midjourney", "stable-diffusion", "sdxl", "flux-", "flux.",
		"whisper", "tts-", "gpt-4o-transcribe", "gpt-4o-mini-tts",
		"omni-moderation", "text-moderation", "moderation",
		"cogvideo", "kling", "wanx", "kolors", "recraft",
		"audio-preview", "realtime-preview",
	} {
		if strings.Contains(lo, kw) {
			return true
		}
	}
	return false
}

// NormalizeModelEntry cleans a raw model ID and display name, omitting Name
// when it duplicates ID.
func NormalizeModelEntry(id, name string) ModelEntry {
	id = strings.TrimSpace(id)
	name = strings.TrimSpace(name)
	if name == id {
		name = ""
	}
	return ModelEntry{ID: id, Name: name}
}

// DedupeStrings trims and deduplicates a string slice preserving order.
func DedupeStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
