package providerprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go-voy/pkg/controlplane/pricing"
)

type authMode string

const (
	authBoth   authMode = "both"
	authBearer authMode = "bearer"
	authXAPI   authMode = "x-api-key"
	authNone   authMode = "none"
)

// listedState deduplicates outbound GET /models calls within a single ListModels
// invocation across protocols (e.g., when Chat, Responses, and Anthropic share
// the same relay host).
type listedState struct {
	askedAt   map[string]struct{} // key: authMode + "|" + url
	lists     map[string]*rawListResult
	preferred authMode
}

type rawListResult struct {
	models    []ModelEntry
	retrieval int
	sourceURL string
}

func newListedState() *listedState {
	return &listedState{
		askedAt:   make(map[string]struct{}),
		lists:     make(map[string]*rawListResult),
		preferred: authBoth,
	}
}

var versionSegRe = regexp.MustCompile(`(?i)^v\d+(beta\d*|alpha\d*)?$`)

// ListModels implements Flow 1: side-effect-free multi-protocol model discovery
// from an unsaved Draft or existing provider config.
func (p *Prober) ListModels(ctx context.Context, draft Draft) (*ListResult, error) {
	if !draft.HasAnyURL() {
		return nil, errors.New("at least one base_url or models_url is required")
	}
	tCtx, cancel := context.WithTimeout(ctx, listTotalTimeout)
	defer cancel()
	tCtx, _ = withUnreached(tCtx)

	key := FirstKey(draft.APIKey)
	client := p.httpClient(draft.InsecureTLS)
	listed := newListedState()

	// 1. Custom models_url takes strict priority: only query that exact URL.
	if mURL := strings.TrimSpace(draft.ModelsURL); mURL != "" {
		if err := p.ValidateURL(mURL); err != nil {
			return nil, fmt.Errorf("models_url blocked: %w", err)
		}
		res, err := p.fetchPagedURL(tCtx, client, mURL, key, APIStyleToProtocol(draft.APIStyle) == ProtoAnthropic, draft.Headers, listed)
		if err != nil {
			return nil, err
		}
		return &ListResult{
			Models:    res.models,
			Retrieval: res.retrieval,
			BySide:    map[string][]ModelEntry{mURL: res.models},
			SourceURL: mURL,
		}, nil
	}

	// 2. Collect protocol sides to query.
	type sideSpec struct {
		proto Protocol
		base  string
	}
	var sides []sideSpec
	addSide := func(proto Protocol, raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		for _, s := range sides {
			if s.proto == proto && s.base == raw {
				return
			}
		}
		sides = append(sides, sideSpec{proto: proto, base: raw})
	}

	addSide(ProtoChat, draft.ChatURL)
	addSide(ProtoResponses, draft.ResponsesURL)
	addSide(ProtoAnthropic, draft.AnthropicURL)
	addSide(ProtoGemini, draft.GeminiURL)
	addSide(ProtoOllama, draft.OllamaURL)

	if len(sides) == 0 && strings.TrimSpace(draft.BaseURL) != "" {
		addSide(APIStyleToProtocol(draft.APIStyle), draft.BaseURL)
	}

	byID := make(map[string]int)
	var merged []ModelEntry
	bySide := make(map[string][]ModelEntry)
	var deadSides []string
	var firstErr error
	var sourceURL string
	retrievalTotal := 0
	succeededSides := 0

	for _, side := range sides {
		if err := p.ValidateURL(side.base); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			deadSides = append(deadSides, string(side.proto)+":"+side.base)
			continue
		}
		var (
			res *rawListResult
			err error
		)
		switch side.proto {
		case ProtoGemini:
			res, err = p.fetchGemini(tCtx, client, side.base, key, draft.Headers)
		case ProtoOllama:
			res, err = p.fetchOllama(tCtx, client, side.base, key, draft.Headers, listed)
		case ProtoAnthropic:
			res, err = p.fetchAtListed(tCtx, client, side.base, key, true, draft.Headers, listed)
		default:
			res, err = p.fetchAtListed(tCtx, client, side.base, key, false, draft.Headers, listed)
		}
		sideKey := string(side.proto) + ":" + side.base
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			deadSides = append(deadSides, sideKey)
			continue
		}
		succeededSides++
		if sourceURL == "" {
			sourceURL = res.sourceURL
		}
		retrievalTotal += res.retrieval
		bySide[sideKey] = res.models
		for _, m := range res.models {
			if idx, exists := byID[m.ID]; exists {
				if merged[idx].Name == "" && m.Name != "" {
					merged[idx].Name = m.Name
				}
				continue
			}
			byID[m.ID] = len(merged)
			merged = append(merged, m)
		}
	}

	if succeededSides == 0 {
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, errors.New("no models endpoint reachable")
	}

	return &ListResult{
		Models:    merged,
		Retrieval: retrievalTotal,
		BySide:    bySide,
		DeadSides: deadSides,
		SourceURL: sourceURL,
	}, nil
}

// listURLs derives candidate /models URLs from a provider Base URL, covering
// bare hosts, /v1, /anthropic, /api, and /openai relay conventions.
func listURLs(rawBase string, isAnthropic bool) []string {
	cleaned := stripKnownEndpoints(strings.TrimSpace(rawBase))
	cleaned = strings.TrimRight(cleaned, "/")
	if cleaned == "" {
		return nil
	}
	u, err := url.Parse(cleaned)
	if err != nil {
		return []string{cleaned + "/models"}
	}

	var candidates []string
	add := func(cand string) {
		cand = strings.TrimSpace(cand)
		if cand != "" && !slices.Contains(candidates, cand) {
			candidates = append(candidates, cand)
		}
	}

	pathSegs := splitPath(u.Path)
	hasVer := hasVersionSegment(pathSegs)

	// 1. Direct {base}/models
	add(cleaned + "/models")

	// 2. If Anthropic or base path has no version segment, try {base}/v1/models
	if isAnthropic || !hasVer {
		add(cleaned + "/v1/models")
	}

	// 3. Strip known relay suffixes (/anthropic, /openai, /api, /v1) to build root fallbacks
	origin := u.Scheme + "://" + u.Host
	if len(pathSegs) > 0 {
		last := strings.ToLower(pathSegs[len(pathSegs)-1])
		rootSegs := append([]string(nil), pathSegs...)
		if last == "anthropic" || last == "openai" || last == "api" || versionSegRe.MatchString(last) {
			rootSegs = rootSegs[:len(rootSegs)-1]
			root := origin
			if len(rootSegs) > 0 {
				root += "/" + strings.Join(rootSegs, "/")
			}
			add(root + "/v1/models")
			add(root + "/models")
			if last == "openai" {
				add(root + "/api/v1/models")
			}
		}
	}
	return candidates
}

func splitPath(p string) []string {
	var segs []string
	for _, s := range strings.Split(strings.Trim(p, "/"), "/") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	return segs
}

func hasVersionSegment(segs []string) bool {
	for _, s := range segs {
		if versionSegRe.MatchString(s) {
			return true
		}
	}
	return false
}

func (p *Prober) fetchAtListed(
	ctx context.Context,
	client *http.Client,
	base string,
	key string,
	isAnthropic bool,
	headers map[string]string,
	listed *listedState,
) (*rawListResult, error) {
	urls := listURLs(base, isAnthropic)
	var lastErr error
	for _, cand := range urls {
		if err := p.ValidateURL(cand); err != nil {
			lastErr = err
			continue
		}
		if cached, ok := listed.lists[cand]; ok {
			return cached, nil
		}
		res, err := p.fetchPagedURL(ctx, client, cand, key, isAnthropic, headers, listed)
		if err == nil {
			listed.lists[cand] = res
			return res, nil
		}
		lastErr = err
		// If the host itself is unreachable, don't waste time trying other paths on it.
		if reason, dead := unreachedFrom(ctx).check(cand); dead {
			return nil, errors.New(reason)
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("failed to fetch models list")
}

// fetchPagedURL implements strict pagination (Paged) + adaptive auth (OneAuth).
// Page 1 sends no pagination query parameters for compatibility with relays that
// reject unknown query params; subsequent pages use after_id + limit=1000 up to
// maxListPages (20). Any mid-page error or stalled cursor fails the whole fetch.
func (p *Prober) fetchPagedURL(
	ctx context.Context,
	client *http.Client,
	targetURL string,
	key string,
	isAnthropic bool,
	headers map[string]string,
	listed *listedState,
) (*rawListResult, error) {
	urlCtx, cancel := context.WithTimeout(ctx, listURLTimeout)
	defer cancel()

	// Pick initial auth mode.
	mode := listed.preferred
	if key == "" {
		mode = authNone
	}

	var (
		allModels []ModelEntry
		seenIDs   = make(map[string]struct{})
		retrieval int
		afterID   string
		prevAfter string
	)

	for page := 1; page <= maxListPages; page++ {
		reqURL := targetURL
		if page > 1 {
			u, err := url.Parse(targetURL)
			if err != nil {
				return nil, err
			}
			q := u.Query()
			q.Set("after_id", afterID)
			q.Set("limit", strconv.Itoa(pageLimit))
			u.RawQuery = q.Encode()
			reqURL = u.String()
		}

		body, status, usedMode, err := p.doListGETWithAuthFallback(urlCtx, client, reqURL, key, isAnthropic, headers, mode, listed, page == 1)
		if err != nil {
			return nil, err
		}
		mode = usedMode
		listed.preferred = usedMode

		if status < 200 || status >= 300 {
			return nil, fmt.Errorf("GET %s returned HTTP %d: %s", targetURL, status, extractErrorSnippet(body))
		}

		pageModels, pageRet, hasMore, lastID, err := parseModelListPage(body)
		if err != nil {
			return nil, fmt.Errorf("decode %s: %w", targetURL, err)
		}
		retrieval += pageRet
		for _, m := range pageModels {
			if _, dup := seenIDs[m.ID]; dup {
				continue
			}
			seenIDs[m.ID] = struct{}{}
			allModels = append(allModels, m)
		}

		if !hasMore {
			return &rawListResult{
				models:    allModels,
				retrieval: retrieval,
				sourceURL: targetURL,
			}, nil
		}
		if lastID == "" || lastID == prevAfter {
			return nil, fmt.Errorf("pagination stalled on %s (last_id=%q)", targetURL, lastID)
		}
		prevAfter = afterID
		afterID = lastID
	}

	return nil, fmt.Errorf("model list at %s exceeded %d pages limit", targetURL, maxListPages)
}

func (p *Prober) doListGETWithAuthFallback(
	ctx context.Context,
	client *http.Client,
	reqURL string,
	key string,
	isAnthropic bool,
	headers map[string]string,
	mode authMode,
	listed *listedState,
	allowFallback bool,
) ([]byte, int, authMode, error) {
	if reason, dead := unreachedFrom(ctx).check(reqURL); dead {
		return nil, 0, mode, errors.New(reason)
	}

	tryOrder := []authMode{mode}
	if allowFallback && key != "" && mode == authBoth {
		if isAnthropic {
			tryOrder = []authMode{authBoth, authXAPI, authBearer}
		} else {
			tryOrder = []authMode{authBoth, authBearer, authXAPI}
		}
	}

	var lastBody []byte
	var lastStatus int
	for _, m := range tryOrder {
		askKey := string(m) + "|" + reqURL
		if _, already := listed.askedAt[askKey]; already && len(tryOrder) > 1 {
			continue
		}
		listed.askedAt[askKey] = struct{}{}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return nil, 0, m, err
		}
		req.Header.Set("Accept", "application/json")
		applyAuthHeaders(req, key, m, isAnthropic)
		applyUserHeaders(req, headers)

		resp, err := client.Do(req)
		if err != nil {
			unreachedFrom(ctx).markIfNetworkError(reqURL, err)
			return nil, 0, m, err
		}
		body, rErr := readBounded(resp.Body)
		_ = resp.Body.Close()
		if rErr != nil {
			return nil, resp.StatusCode, m, rErr
		}
		lastBody = body
		lastStatus = resp.StatusCode
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return body, resp.StatusCode, m, nil
		}
		// Only retry single-header auth when dual-header gets 401/403.
		if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
			return body, resp.StatusCode, m, nil
		}
	}
	return lastBody, lastStatus, mode, nil
}

func applyAuthHeaders(req *http.Request, key string, mode authMode, isAnthropic bool) {
	if isAnthropic {
		req.Header.Set("anthropic-version", "2023-06-01")
	}
	if key == "" {
		return
	}
	switch mode {
	case authBoth:
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("x-api-key", key)
	case authBearer:
		req.Header.Set("Authorization", "Bearer "+key)
	case authXAPI:
		req.Header.Set("x-api-key", key)
	}
}

// fetchGemini implements Gemini's dedicated /models?pageSize=1000 protocol with
// x-goog-api-key header, pageToken pagination (max 20 pages), models/ prefix
// stripping, and supportedGenerationMethods filtering.
func (p *Prober) fetchGemini(
	ctx context.Context,
	client *http.Client,
	rawBase string,
	key string,
	headers map[string]string,
) (*rawListResult, error) {
	normBase := DetectBase(rawBase, ProtoGemini)
	if err := p.ValidateURL(normBase); err != nil {
		return nil, err
	}
	urlCtx, cancel := context.WithTimeout(ctx, listURLTimeout)
	defer cancel()

	endpoint := strings.TrimRight(normBase, "/") + "/models"
	var (
		out        []ModelEntry
		seen       = make(map[string]struct{})
		retrieval  int
		pageToken  string
		prevToken  string
	)

	for page := 1; page <= maxListPages; page++ {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, err
		}
		q := u.Query()
		q.Set("pageSize", strconv.Itoa(pageLimit))
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}
		u.RawQuery = q.Encode()
		reqURL := u.String()

		if reason, dead := unreachedFrom(urlCtx).check(reqURL); dead {
			return nil, errors.New(reason)
		}
		req, err := http.NewRequestWithContext(urlCtx, http.MethodGet, reqURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		if key != "" {
			req.Header.Set("x-goog-api-key", key)
		}
		applyUserHeaders(req, headers)

		resp, err := client.Do(req)
		if err != nil {
			unreachedFrom(urlCtx).markIfNetworkError(reqURL, err)
			return nil, err
		}
		body, rErr := readBounded(resp.Body)
		_ = resp.Body.Close()
		if rErr != nil {
			return nil, rErr
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("GET %s returned HTTP %d: %s", endpoint, resp.StatusCode, extractErrorSnippet(body))
		}

		var payload struct {
			Models []struct {
				Name                       string   `json:"name"`
				DisplayName                string   `json:"displayName"`
				SupportedGenerationMethods []string `json:"supportedGenerationMethods"`
			} `json:"models"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, fmt.Errorf("decode gemini models: %w", err)
		}

		for _, m := range payload.Models {
			id := strings.TrimPrefix(strings.TrimSpace(m.Name), "models/")
			if id == "" {
				continue
			}
			supportsGen := false
			supportsEmbed := false
			for _, meth := range m.SupportedGenerationMethods {
				switch meth {
				case "generateContent", "streamGenerateContent":
					supportsGen = true
				case "embedContent", "batchEmbedContents":
					supportsEmbed = true
				}
			}
			if !supportsGen {
				if supportsEmbed || IsRetrievalModel(id) {
					retrieval++
				}
				continue
			}
			if IsImageOrMediaModel(id) {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, NormalizeModelEntry(id, m.DisplayName))
		}

		if payload.NextPageToken == "" {
			return &rawListResult{
				models:    out,
				retrieval: retrieval,
				sourceURL: endpoint,
			}, nil
		}
		if payload.NextPageToken == prevToken {
			return nil, fmt.Errorf("gemini pagination stalled (token=%q)", payload.NextPageToken)
		}
		prevToken = pageToken
		pageToken = payload.NextPageToken
	}

	return nil, fmt.Errorf("gemini models exceeded %d pages limit", maxListPages)
}

func (p *Prober) fetchOllama(
	ctx context.Context,
	client *http.Client,
	rawBase string,
	key string,
	headers map[string]string,
	listed *listedState,
) (*rawListResult, error) {
	norm := DetectBase(rawBase, ProtoOllama)
	tagsURL := strings.TrimRight(norm, "/") + "/api/tags"
	if err := p.ValidateURL(tagsURL); err == nil {
		urlCtx, cancel := context.WithTimeout(ctx, listURLTimeout)
		req, rErr := http.NewRequestWithContext(urlCtx, http.MethodGet, tagsURL, nil)
		if rErr == nil {
			req.Header.Set("Accept", "application/json")
			if key != "" {
				req.Header.Set("Authorization", "Bearer "+key)
			}
			applyUserHeaders(req, headers)
			resp, dErr := client.Do(req)
			if dErr == nil {
				body, bErr := readBounded(resp.Body)
				_ = resp.Body.Close()
				cancel()
				if bErr == nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
					models, ret, _, _, pErr := parseModelListPage(body)
					if pErr == nil {
						return &rawListResult{models: models, retrieval: ret, sourceURL: tagsURL}, nil
					}
				}
			} else {
				unreachedFrom(ctx).markIfNetworkError(tagsURL, dErr)
				cancel()
			}
		} else {
			cancel()
		}
	}
	return p.fetchAtListed(ctx, client, rawBase, key, false, headers, listed)
}

// parseModelListPage decodes OpenAI ({"data": [...]}), Anthropic ({"data": [...],
// "has_more": true, "last_id": "..."}), Ollama ({"models": [...]}), or bare
// JSON array responses, separating chat models from retrieval models and
// dropping image/video/audio-only models.
func parseModelListPage(body []byte) (models []ModelEntry, retrieval int, hasMore bool, lastID string, err error) {
	type rawItem struct {
		ID          string                     `json:"id"`
		Name        string                     `json:"name"`
		DisplayName string                     `json:"display_name"`
		Slug        string                     `json:"slug"`
		Model       string                     `json:"model"`
		Pricing     *pricing.OpenRouterPricing `json:"pricing"`
	}
	var envelope struct {
		Data    []rawItem `json:"data"`
		Models  []rawItem `json:"models"`
		HasMore bool      `json:"has_more"`
		LastID  string    `json:"last_id"`
	}
	items := []rawItem(nil)
	if err := json.Unmarshal(body, &envelope); err == nil && (envelope.Data != nil || envelope.Models != nil) {
		if len(envelope.Data) > 0 {
			items = envelope.Data
		} else {
			items = envelope.Models
		}
		hasMore = envelope.HasMore
		lastID = strings.TrimSpace(envelope.LastID)
	} else {
		var arr []rawItem
		if aErr := json.Unmarshal(body, &arr); aErr != nil {
			return nil, 0, false, "", errors.New("unrecognized JSON model list format")
		}
		items = arr
	}

	seen := make(map[string]struct{}, len(items))
	for _, it := range items {
		id := firstNonEmpty(it.ID, it.Model, it.Name, it.Slug)
		if id == "" {
			continue
		}
		if IsRetrievalModel(id) {
			retrieval++
			continue
		}
		if IsImageOrMediaModel(id) {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		friendly := firstNonEmpty(it.DisplayName, it.Name)
		entry := NormalizeModelEntry(id, friendly)
		if it.Pricing != nil {
			if parsedPrice, ok := pricing.ParseOpenRouterPricing(*it.Pricing); ok {
				cp := parsedPrice
				entry.Pricing = &cp
			}
		}
		models = append(models, entry)
	}
	if hasMore && lastID == "" && len(items) > 0 {
		last := items[len(items)-1]
		lastID = firstNonEmpty(last.ID, last.Model, last.Name, last.Slug)
	}
	return models, retrieval, hasMore, lastID, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v != "" {
			return v
		}
	}
	return ""
}

func extractErrorSnippet(body []byte) string {
	if len(body) == 0 {
		return "empty response"
	}
	var obj struct {
		Error any    `json:"error"`
		Msg   string `json:"message"`
	}
	if json.Unmarshal(body, &obj) == nil {
		if m, ok := obj.Error.(map[string]any); ok {
			if msg, ok := m["message"].(string); ok && strings.TrimSpace(msg) != "" {
				return truncateSnippet(msg)
			}
		}
		if s, ok := obj.Error.(string); ok && strings.TrimSpace(s) != "" {
			return truncateSnippet(s)
		}
		if strings.TrimSpace(obj.Msg) != "" {
			return truncateSnippet(obj.Msg)
		}
	}
	return truncateSnippet(string(body))
}

func truncateSnippet(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}
