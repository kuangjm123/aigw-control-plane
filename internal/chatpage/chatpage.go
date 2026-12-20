// Package chatpage implements the embedded AI Web Chat page (/deepseek-chat/)
// hosted by aigw-control-plane and backed by go-voy data plane using issued
// VirtualKeys (vk_...).
package chatpage

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

//go:embed assets/chat-demo-v0.1.1.zip
var embeddedChatDemoZip []byte

//go:embed assets/bridge.js
var embeddedBridgeJS []byte

// EmbeddedChatDemoZipSHA256 is the expected SHA-256 digest of the bundled
// official deepseek-ai/chat-demo v0.1.1 archive.
const EmbeddedChatDemoZipSHA256 = "a7881be425c5c6ba63bc4909fb4c5cc8af4350ec7a9bd50486908f264d370b17"

const (
	BasePrefix           = "/deepseek-chat"
	ModelCookieName      = "aigw_chat_model"
	TeamCookieName       = "aigw_chat_team"
	maxFileBytes         = 20 << 20  // 20 MiB per attachment
	maxPoolBytes         = 200 << 20 // 200 MiB total memory pool
	maxTextRunes         = 400_000   // max text characters extracted from text attachments
	maxMsgBodyBytes      = 256 << 20 // 256 MiB max messages request body
	maxASRBytes          = 30 << 20  // 30 MiB max ASR audio upload
	maxReadURLRounds     = 10
	maxConcurrentFetches = 16
	defaultChatSystem    = "该助手为DeepSeek，由深度求索公司创造。"
)

const chatCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: blob:; font-src 'self' data:; media-src 'self' blob:; " +
	"worker-src 'self' blob:; connect-src 'self'; object-src 'none'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'self'"

var defaultModelRe = regexp.MustCompile(`(?i)deepseek.*flash`)

// Options configures the embedded ChatPage handler.
type Options struct {
	// DataPlaneURL is the go-voy HTTP ingress base URL (e.g. http://127.0.0.1:10080).
	DataPlaneURL string
	// ChatDemoZip is an optional path to a deepseek-ai/chat-demo build zip.
	// When provided, it is unpacked and patched in memory per the guide;
	// otherwise the built-in zero-build Web Chat SPA is served.
	ChatDemoZip string
	// HTTPClient is an optional HTTP client used to call DataPlaneURL (for tests).
	HTTPClient *http.Client
	// TeamResolver optionally maps a VirtualKey key_id (e.g. "vk_abc123") to its
	// owning team_id so team-scoped BYOK routes (/teams/<team_id>/v1) work
	// automatically without requiring an explicit X-AIGW-Team header or cookie.
	TeamResolver func(ctx context.Context, keyID string) (string, bool)
	// AllowPrivateFetch disables private-IP blocking in fetchPage (tests only).
	AllowPrivateFetch bool
}

// Handler serves both the static Web Chat UI and the VirtualKey-authenticated
// chat bridge endpoints under /deepseek-chat/.
type Handler struct {
	dataPlaneURL string
	zipPath      string
	dpClient     *http.Client
	fetchClient  *http.Client
	fetchSem     chan struct{}
	teamResolver func(ctx context.Context, keyID string) (string, bool)
	allowPrivate bool

	filesOnce sync.Once
	files     map[string]staticAsset
	filesErr  error

	pool *filePool
	mux  *http.ServeMux
}

type staticAsset struct {
	data        []byte
	contentType string
	immutable   bool
}

// New creates a ChatPage Handler ready to mount at /deepseek-chat/.
func New(opts Options) *Handler {
	dpURL := strings.TrimRight(strings.TrimSpace(opts.DataPlaneURL), "/")
	if dpURL == "" {
		dpURL = "http://127.0.0.1:10080"
	}
	dpClient := opts.HTTPClient
	if dpClient == nil {
		dpClient = &http.Client{
			Transport: &http.Transport{
				MaxIdleConns:        32,
				IdleConnTimeout:     60 * time.Second,
				DisableCompression:  true, // never gzip SSE streams
				TLSHandshakeTimeout: 10 * time.Second,
			},
		}
	}
	h := &Handler{
		dataPlaneURL: dpURL,
		zipPath:      strings.TrimSpace(opts.ChatDemoZip),
		dpClient:     dpClient,
		fetchClient:  newPublicFetchClient(opts.AllowPrivateFetch),
		fetchSem:     make(chan struct{}, maxConcurrentFetches),
		teamResolver: opts.TeamResolver,
		allowPrivate: opts.AllowPrivateFetch,
		pool:         newFilePool(maxFileBytes, maxPoolBytes),
		mux:          http.NewServeMux(),
	}
	h.registerRoutes()
	return h
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) registerRoutes() {
	h.mux.HandleFunc("GET "+BasePrefix, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, BasePrefix+"/", http.StatusMovedPermanently)
	})
	h.mux.HandleFunc("GET "+BasePrefix+"/models", h.handleModels)
	h.mux.HandleFunc("POST "+BasePrefix+"/anthropic/v1/messages", h.handleMessages)
	h.mux.HandleFunc("POST "+BasePrefix+"/anthropic/v1/files", h.handleUploadFile)
	h.mux.HandleFunc("DELETE "+BasePrefix+"/anthropic/v1/files/{id}", h.handleDeleteFile)
	h.mux.HandleFunc("POST "+BasePrefix+"/v1/tools/asr", h.handleASR)
	h.mux.HandleFunc("POST "+BasePrefix+"/v1/tools/tts", h.handleTTS)
	h.mux.HandleFunc(BasePrefix+"/", h.handleStatic)
}

func (h *Handler) loadStaticAssets() (map[string]staticAsset, error) {
	h.filesOnce.Do(func() {
		if h.zipPath != "" {
			h.files, h.filesErr = loadPatchedChatDemoZip(h.zipPath)
			return
		}
		h.files, h.filesErr = loadPatchedChatDemoZipBytes(embeddedChatDemoZip)
	})
	return h.files, h.filesErr
}

// loadPatchedChatDemoZip loads an external chat-demo zip from disk and patches
// it in memory.
func loadPatchedChatDemoZip(zipPath string) (map[string]staticAsset, error) {
	rawZip, err := os.ReadFile(zipPath)
	if err != nil {
		return nil, fmt.Errorf("read chat-demo zip: %w", err)
	}
	return loadPatchedChatDemoZipBytes(rawZip)
}

// loadPatchedChatDemoZipBytes implements Magpie's zero-build in-memory patching
// for deepseek-ai/chat-demo zip:
//  1. Verifies and replaces `let m="https://api.deepseek.com"` exactly once in
//     static/js/main.*.js with `let m=location.origin+"/deepseek-chat"`.
//  2. Injects `<script defer src="bridge.js"></script>` into index.html before
//     the main script tag, and mounts bridge.js alongside the unpacked assets.
func loadPatchedChatDemoZipBytes(rawZip []byte) (map[string]staticAsset, error) {
	zr, err := zip.NewReader(bytes.NewReader(rawZip), int64(len(rawZip)))
	if err != nil {
		return nil, fmt.Errorf("open chat-demo zip: %w", err)
	}

	out := make(map[string]staticAsset, len(zr.File)+1)
	patchedOrigin := false
	patchedIndex := false

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		clean := path.Clean(strings.TrimPrefix(f.Name, "/"))
		if clean == "." || strings.HasPrefix(clean, "../") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, rErr := io.ReadAll(rc)
		_ = rc.Close()
		if rErr != nil {
			return nil, rErr
		}

		if strings.HasPrefix(clean, "static/js/main.") && strings.HasSuffix(clean, ".js") {
			target := []byte(`let m="https://api.deepseek.com"`)
			if count := bytes.Count(data, target); count == 1 {
				data = bytes.Replace(data, target, []byte(`let m=location.origin+"`+BasePrefix+`"`), 1)
				patchedOrigin = true
			}
		}
		if clean == "index.html" {
			marker := []byte(`<script defer src="static/js/main`)
			if idx := bytes.Index(data, marker); idx >= 0 {
				inject := []byte(`<script defer src="bridge.js"></script>`)
				next := make([]byte, 0, len(data)+len(inject))
				next = append(next, data[:idx]...)
				next = append(next, inject...)
				next = append(next, data[idx:]...)
				data = next
				patchedIndex = true
			}
		}

		out[clean] = staticAsset{
			data:        data,
			contentType: mimeByExt(clean),
			immutable:   strings.HasPrefix(clean, "static/"),
		}
	}

	if !patchedOrigin || !patchedIndex {
		return nil, fmt.Errorf("chat-demo zip patch check failed (origin=%v, index=%v)", patchedOrigin, patchedIndex)
	}
	out["bridge.js"] = staticAsset{
		data:        embeddedBridgeJS,
		contentType: "application/javascript; charset=utf-8",
		immutable:   false,
	}
	return out, nil
}

func mimeByExt(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js":
		return "application/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json":
		return "application/json"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	default:
		if ct := mime.TypeByExtension(filepath.Ext(name)); ct != "" {
			return ct
		}
		return "application/octet-stream"
	}
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", chatCSP)
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

// handleStatic serves embedded static files with strict CSP and path traversal guards.
func (h *Handler) handleStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.RawPath != "" {
		http.NotFound(w, r)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, BasePrefix+"/")
	if rest == "" {
		rest = "index.html"
	}
	if path.Clean(rest) != rest || strings.HasPrefix(rest, "../") || strings.Contains(rest, "\\") {
		http.NotFound(w, r)
		return
	}

	assets, err := h.loadStaticAssets()
	if err != nil {
		http.Error(w, "chat page assets unavailable: "+err.Error(), http.StatusInternalServerError)
		return
	}
	asset, ok := assets[rest]
	if !ok {
		http.NotFound(w, r)
		return
	}

	setSecurityHeaders(w)
	w.Header().Set("Content-Type", asset.contentType)
	if asset.immutable {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(asset.data)
	}
}

// --- VirtualKey extraction & DataPlane path helpers ---

// extractVirtualKey extracts the issued VirtualKey credential (vk_...) from
// Authorization: Bearer <vk> or X-Api-Key: <vk> and returns (rawToken, keyID).
func extractVirtualKey(r *http.Request) (rawToken string, keyID string, err error) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if hdr != "" {
		parts := strings.SplitN(hdr, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			rawToken = strings.TrimSpace(parts[1])
		}
	}
	if rawToken == "" {
		rawToken = strings.TrimSpace(r.Header.Get("X-Api-Key"))
	}
	if rawToken == "" {
		return "", "", errors.New("missing VirtualKey (Authorization: Bearer vk_...)")
	}
	dot := strings.IndexByte(rawToken, '.')
	if !strings.HasPrefix(rawToken, "vk_") || dot <= 3 || dot == len(rawToken)-1 {
		return "", "", errors.New("invalid VirtualKey format (expected vk_<key_id>.<secret>)")
	}
	return rawToken, rawToken[:dot], nil
}

func sanitizeTeamID(team string) string {
	team = strings.TrimSpace(team)
	if team == "" || strings.ContainsAny(team, "/ \\?#") {
		return ""
	}
	return team
}

type modelItem struct {
	ID          string `json:"id"`
	Object      string `json:"object"`
	DisplayName string `json:"display_name,omitempty"`
	routePrefix string
}

type visibleModelsResult struct {
	models        []modelItem
	defaultPrefix string
}

// fetchModelsFromPrefix queries one data-plane /models endpoint with the
// caller's VirtualKey so authentication and allowed_models filtering are
// enforced authoritatively by go-voy.
func (h *Handler) fetchModelsFromPrefix(ctx context.Context, prefix, vkToken string) ([]modelItem, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.dataPlaneURL+prefix+"/models", nil)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	req.Header.Set("Authorization", "Bearer "+vkToken)
	req.Header.Set("Accept", "application/json")

	resp, err := h.dpClient.Do(req)
	if err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("data plane unreachable (%s): %w", h.dataPlaneURL, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, errors.New(extractJSONError(body, resp.Status))
	}

	var parsed struct {
		Data []struct {
			ID          string `json:"id"`
			DisplayName string `json:"display_name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("decode data plane models: %w", err)
	}
	out := make([]modelItem, 0, len(parsed.Data))
	for _, m := range parsed.Data {
		if strings.TrimSpace(m.ID) == "" {
			continue
		}
		dn := strings.TrimSpace(m.DisplayName)
		if dn == "" {
			dn = m.ID
		}
		out = append(out, modelItem{
			ID:          m.ID,
			Object:      "model",
			DisplayName: dn,
			routePrefix: prefix,
		})
	}
	return out, http.StatusOK, nil
}

// fetchVisibleModels queries go-voy /models across the caller's applicable
// route prefix(es):
//   - Explicit X-AIGW-Team header pins that team's /teams/<team>/v1 route
//     (falling back to /v1 only if /teams/<team>/v1 returns 404).
//   - Otherwise, resolves the VirtualKey's owning team via TeamResolver (falling
//     back to aigw_chat_team cookie) and merges visible models from both
//     /teams/<team>/v1 and /v1 so team BYOK and platform shared models work
//     seamlessly even when a user pastes vk_... directly into /deepseek-chat/.
func (h *Handler) fetchVisibleModels(r *http.Request, vkToken, keyID string) (visibleModelsResult, int, error) {
	hdrTeam := sanitizeTeamID(r.Header.Get("X-AIGW-Team"))
	if hdrTeam != "" {
		teamPrefix := "/teams/" + url.PathEscape(hdrTeam) + "/v1"
		models, status, err := h.fetchModelsFromPrefix(r.Context(), teamPrefix, vkToken)
		if err == nil {
			return visibleModelsResult{models: models, defaultPrefix: teamPrefix}, http.StatusOK, nil
		}
		if status != http.StatusNotFound {
			return visibleModelsResult{}, status, err
		}
		models, status, err = h.fetchModelsFromPrefix(r.Context(), "/v1", vkToken)
		if err != nil {
			return visibleModelsResult{}, status, err
		}
		return visibleModelsResult{models: models, defaultPrefix: "/v1"}, http.StatusOK, nil
	}

	var team string
	if h.teamResolver != nil && keyID != "" {
		if t, ok := h.teamResolver(r.Context(), keyID); ok {
			team = sanitizeTeamID(t)
		}
	}
	if team == "" {
		if c, err := r.Cookie(TeamCookieName); err == nil {
			team = sanitizeTeamID(c.Value)
		}
	}

	var prefixes []string
	if team != "" {
		prefixes = append(prefixes, "/teams/"+url.PathEscape(team)+"/v1")
	}
	prefixes = append(prefixes, "/v1")

	var (
		merged        []modelItem
		seen          = make(map[string]struct{})
		defaultPrefix string
		anyOK         bool
		bestErrStatus int
		bestErr       error
	)
	errPriority := func(code int) int {
		switch {
		case code == http.StatusUnauthorized:
			return 4
		case code == http.StatusForbidden:
			return 3
		case code >= 500:
			return 2
		case code == http.StatusNotFound:
			return 1
		default:
			return 2
		}
	}

	for _, prefix := range prefixes {
		models, status, err := h.fetchModelsFromPrefix(r.Context(), prefix, vkToken)
		if err != nil {
			if status == http.StatusUnauthorized {
				// Invalid or revoked VirtualKey: fail fast immediately.
				return visibleModelsResult{}, status, err
			}
			if bestErr == nil || errPriority(status) > errPriority(bestErrStatus) {
				bestErr = err
				bestErrStatus = status
			}
			continue
		}
		if !anyOK {
			anyOK = true
			defaultPrefix = prefix
		}
		for _, m := range models {
			if _, dup := seen[m.ID]; dup {
				continue
			}
			seen[m.ID] = struct{}{}
			merged = append(merged, m)
		}
	}

	if !anyOK {
		if bestErrStatus == 0 {
			bestErrStatus = http.StatusNotFound
		}
		if bestErr == nil {
			bestErr = errors.New("no route match")
		}
		return visibleModelsResult{}, bestErrStatus, bestErr
	}
	return visibleModelsResult{models: merged, defaultPrefix: defaultPrefix}, http.StatusOK, nil
}

func chooseDefaultModel(models []modelItem) string {
	for _, m := range models {
		if defaultModelRe.MatchString(m.ID) {
			return m.ID
		}
	}
	if len(models) > 0 {
		return models[0].ID
	}
	return ""
}

func resolveSelectedModel(r *http.Request, requested string, vis visibleModelsResult) (string, string) {
	lookup := func(id string) (string, string, bool) {
		if id == "" {
			return "", "", false
		}
		for _, m := range vis.models {
			if m.ID == id {
				p := m.routePrefix
				if p == "" {
					p = vis.defaultPrefix
				}
				return m.ID, p, true
			}
		}
		return "", "", false
	}

	// 1. Cookie set by bridge.js / model selector takes priority (matching guide §四.1).
	if c, err := r.Cookie(ModelCookieName); err == nil && c.Value != "" {
		if decoded, err := url.QueryUnescape(c.Value); err == nil {
			if id, prefix, ok := lookup(strings.TrimSpace(decoded)); ok {
				return id, prefix
			}
		}
	}
	// 2. Explicit model from request body if visible.
	if id, prefix, ok := lookup(strings.TrimSpace(requested)); ok {
		return id, prefix
	}
	// 3. Fallback to default model (preferring deepseek*flash, else first visible).
	if def := chooseDefaultModel(vis.models); def != "" {
		if id, prefix, ok := lookup(def); ok {
			return id, prefix
		}
	}
	fallbackPrefix := vis.defaultPrefix
	if fallbackPrefix == "" {
		fallbackPrefix = "/v1"
	}
	return strings.TrimSpace(requested), fallbackPrefix
}

// handleModels implements GET /deepseek-chat/models.
func (h *Handler) handleModels(w http.ResponseWriter, r *http.Request) {
	vkToken, keyID, err := extractVirtualKey(r)
	if err != nil {
		writeChatError(w, http.StatusUnauthorized, "authentication_error", err.Error())
		return
	}
	vis, status, err := h.fetchVisibleModels(r, vkToken, keyID)
	if err != nil {
		writeChatError(w, status, "upstream_error", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"object":  "list",
		"data":    vis.models,
		"default": chooseDefaultModel(vis.models),
	})
}

// --- In-memory Attachment Pool (20 MiB/file, 200 MiB total, FIFO, VirtualKey isolated) ---

type storedFile struct {
	id        string
	owner     string // VirtualKey key_id
	filename  string
	kind      string // "image" | "pdf" | "text"
	mediaType string
	data      []byte
	text      string
	truncated int
	createdAt time.Time
}

type filePool struct {
	mu       sync.Mutex
	maxFile  int64
	maxTotal int64
	total    int64
	order    []string
	items    map[string]*storedFile
}

func newFilePool(maxFile, maxTotal int64) *filePool {
	return &filePool{
		maxFile:  maxFile,
		maxTotal: maxTotal,
		items:    make(map[string]*storedFile),
	}
}

func (fp *filePool) put(owner, filename string, raw []byte) (*storedFile, int, error) {
	if int64(len(raw)) > fp.maxFile {
		return nil, http.StatusRequestEntityTooLarge, fmt.Errorf("file exceeds %d MiB limit", fp.maxFile>>20)
	}
	kind, mediaType, text, truncated, err := sniffChatFile(raw)
	if err != nil {
		return nil, http.StatusUnsupportedMediaType, err
	}
	var idBuf [12]byte
	_, _ = rand.Read(idBuf[:])
	id := "file_" + hex.EncodeToString(idBuf[:])

	sf := &storedFile{
		id:        id,
		owner:     owner,
		filename:  sanitizeFilename(filename),
		kind:      kind,
		mediaType: mediaType,
		data:      raw,
		text:      text,
		truncated: truncated,
		createdAt: time.Now().UTC(),
	}

	fp.mu.Lock()
	defer fp.mu.Unlock()

	fp.items[id] = sf
	fp.order = append(fp.order, id)
	fp.total += int64(len(raw))

	// FIFO eviction while exceeding global pool cap (always retain the newest upload).
	for fp.total > fp.maxTotal && len(fp.order) > 1 {
		oldestID := fp.order[0]
		fp.order = fp.order[1:]
		if old, ok := fp.items[oldestID]; ok {
			fp.total -= int64(len(old.data))
			delete(fp.items, oldestID)
		}
	}
	return sf, http.StatusOK, nil
}

func (fp *filePool) get(owner, id string) (*storedFile, bool) {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	sf, ok := fp.items[id]
	if !ok || sf.owner != owner {
		return nil, false
	}
	return sf, true
}

func (fp *filePool) delete(owner, id string) bool {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	sf, ok := fp.items[id]
	if !ok || sf.owner != owner {
		return false
	}
	fp.total -= int64(len(sf.data))
	delete(fp.items, id)
	return true
}

func sniffChatFile(raw []byte) (kind, mediaType, text string, truncated int, err error) {
	detected := http.DetectContentType(raw)
	baseCT := strings.Split(detected, ";")[0]
	switch baseCT {
	case "image/png", "image/jpeg", "image/gif", "image/webp":
		return "image", baseCT, "", 0, nil
	case "application/pdf":
		return "pdf", "application/pdf", "", 0, nil
	}
	// Check valid UTF-8 text without NUL bytes.
	if utf8.Valid(raw) && bytes.IndexByte(raw, 0) < 0 {
		s := string(raw)
		runes := []rune(s)
		if len(runes) > maxTextRunes {
			truncated = len(runes) - maxTextRunes
			s = string(runes[:maxTextRunes])
		}
		return "text", "text/plain; charset=utf-8", s, truncated, nil
	}
	return "", "", "", 0, errors.New("unsupported file type; please upload PNG/JPEG/GIF/WebP images, PDF documents, or UTF-8 text files (convert Office/Word/PPT files to PDF first)")
}

func (sf *storedFile) toAnthropicBlock() map[string]any {
	switch sf.kind {
	case "image":
		return map[string]any{
			"type": "image",
			"source": map[string]any{
				"type":       "base64",
				"media_type": sf.mediaType,
				"data":       base64.StdEncoding.EncodeToString(sf.data),
			},
		}
	case "pdf":
		return map[string]any{
			"type":  "document",
			"title": sf.filename,
			"source": map[string]any{
				"type":       "base64",
				"media_type": "application/pdf",
				"data":       base64.StdEncoding.EncodeToString(sf.data),
			},
		}
	default:
		txt := fmt.Sprintf("File %s:\n\n%s", sf.filename, sf.text)
		if sf.truncated > 0 {
			txt += fmt.Sprintf("\n\n[... %d more characters truncated]", sf.truncated)
		}
		return map[string]any{
			"type": "text",
			"text": txt,
		}
	}
}

func sanitizeFilename(name string) string {
	name = strings.TrimSpace(filepath.Base(name))
	if name == "" || name == "." || name == "/" {
		return "attachment"
	}
	return name
}

func (h *Handler) handleUploadFile(w http.ResponseWriter, r *http.Request) {
	vkToken, keyID, err := extractVirtualKey(r)
	if err != nil {
		writeChatError(w, http.StatusUnauthorized, "authentication_error", err.Error())
		return
	}
	// Verify VirtualKey is valid on data plane before allocating memory in the pool.
	if _, status, err := h.fetchVisibleModels(r, vkToken, keyID); err != nil {
		writeChatError(w, status, "authentication_error", err.Error())
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxFileBytes+(1<<20))
	if err := r.ParseMultipartForm(maxFileBytes); err != nil {
		writeChatError(w, http.StatusBadRequest, "invalid_request_error", "invalid multipart file upload: "+err.Error())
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

	raw, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	if err != nil {
		writeChatError(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	sf, status, err := h.pool.put(keyID, header.Filename, raw)
	if err != nil {
		writeChatError(w, status, "invalid_request_error", err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":         sf.id,
		"type":       "file",
		"filename":   sf.filename,
		"mime_type":  sf.mediaType,
		"kind":       sf.kind,
		"size_bytes": len(sf.data),
		"created_at": sf.createdAt.Format(time.RFC3339),
	})
}

func (h *Handler) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	_, keyID, err := extractVirtualKey(r)
	if err != nil {
		writeChatError(w, http.StatusUnauthorized, "authentication_error", err.Error())
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !h.pool.delete(keyID, id) {
		writeChatError(w, http.StatusNotFound, "not_found_error", "file not found")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":      id,
		"type":    "file_deleted",
		"deleted": true,
	})
}

func writeChatError(w http.ResponseWriter, status int, errType, msg string) {
	if status <= 0 {
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type": "error",
		"error": map[string]any{
			"type":    errType,
			"message": msg,
		},
	})
}

func extractJSONError(body []byte, fallback string) string {
	var env struct {
		Error any    `json:"error"`
		Msg   string `json:"message"`
	}
	if json.Unmarshal(body, &env) == nil {
		if m, ok := env.Error.(map[string]any); ok {
			if s, ok := m["message"].(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
		if s, ok := env.Error.(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
		if strings.TrimSpace(env.Msg) != "" {
			return env.Msg
		}
	}
	s := strings.TrimSpace(string(body))
	if s != "" {
		if len(s) > 300 {
			return s[:300] + "..."
		}
		return s
	}
	return fallback
}
