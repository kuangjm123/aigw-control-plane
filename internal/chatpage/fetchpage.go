package chatpage

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"go-voy/pkg/aigw"
)

const (
	fetchPageTimeout  = 30 * time.Second
	fetchPageMaxBytes = 5 << 20 // 5 MiB
	fetchPageMaxRunes = 40_000
	fetchMaxRedirects = 10
)

func newPublicFetchClient(allowPrivate bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !allowPrivate {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				if err := aigw.ValidateEndpointHost(host, true); err != nil {
					return nil, fmt.Errorf("blocked host %q: %w", host, err)
				}
				ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
				if err != nil {
					return nil, err
				}
				if len(ips) == 0 {
					return nil, fmt.Errorf("no IP addresses resolved for %q", host)
				}
				for _, ip := range ips {
					if err := aigw.ValidateEndpointHost(ip.IP.String(), true); err != nil {
						return nil, fmt.Errorf("blocked resolved IP %s: %w", ip.IP.String(), err)
					}
				}
				addr = net.JoinHostPort(ips[0].IP.String(), port)
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   fetchPageTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= fetchMaxRedirects {
				return fmt.Errorf("stopped after %d redirects", fetchMaxRedirects)
			}
			return validateFetchURL(req.URL.String(), allowPrivate)
		},
	}
}

func validateFetchURL(rawURL string, allowPrivate bool) error {
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("only http:// and https:// URLs are allowed")
	}
	if u.User != nil {
		return errors.New("URL must not contain userinfo")
	}
	if !allowPrivate {
		if err := aigw.ValidateEndpointHost(u.Hostname(), true); err != nil {
			return err
		}
	}
	return nil
}

type fetchedPage struct {
	URL     string
	Title   string
	Content string
}

// fetchPage fetches a public web page for the read_url tool with strict SSRF
// validation, 30s timeout, 5 MiB body limit, and HTML-to-Markdown conversion.
func (h *Handler) fetchPage(ctx context.Context, rawURL string) (*fetchedPage, error) {
	if err := validateFetchURL(rawURL, h.allowPrivate); err != nil {
		return nil, err
	}
	fCtx, cancel := context.WithTimeout(ctx, fetchPageTimeout)
	defer cancel()

	// Reserve a bounded concurrency slot to prevent resource exhaustion from
	// parallel or malicious read_url tool loops.
	if h.fetchSem != nil {
		select {
		case h.fetchSem <- struct{}{}:
			defer func() { <-h.fetchSem }()
		case <-fCtx.Done():
			return nil, fmt.Errorf("fetchPage concurrency limit reached: %w", fCtx.Err())
		}
	}

	req, err := http.NewRequestWithContext(fCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "aigw-chatpage/1.0 (+read_url)")
	req.Header.Set("Accept", "text/html,text/plain,application/xhtml+xml,application/json;q=0.9,*/*;q=0.1")

	resp, err := h.fetchClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d fetching %s", resp.StatusCode, rawURL)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, fetchPageMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > fetchPageMaxBytes {
		raw = raw[:fetchPageMaxBytes]
	}

	ct := strings.ToLower(strings.Split(resp.Header.Get("Content-Type"), ";")[0])
	if ct == "" {
		ct = strings.ToLower(strings.Split(http.DetectContentType(raw), ";")[0])
	}
	isHTML := ct == "text/html" || ct == "application/xhtml+xml"
	isText := strings.HasPrefix(ct, "text/") || ct == "application/json" || ct == "application/xml" || ct == "application/javascript"
	if !isHTML && !isText {
		return nil, fmt.Errorf("unsupported non-text content type %q", ct)
	}
	if !utf8.Valid(raw) {
		raw = []byte(strings.ToValidUTF8(string(raw), ""))
	}

	title := rawURL
	text := string(raw)
	if isHTML {
		if t := extractHTMLTitle(text); t != "" {
			title = t
		}
		text = htmlToMarkdown(text)
	}
	runes := []rune(strings.TrimSpace(text))
	if len(runes) > fetchPageMaxRunes {
		text = string(runes[:fetchPageMaxRunes]) + "\n\n[... content truncated at 40,000 characters]"
	}
	return &fetchedPage{
		URL:     resp.Request.URL.String(),
		Title:   title,
		Content: text,
	}, nil
}

var (
	reTitle       = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reStripBlocks = regexp.MustCompile(`(?is)<(script|style|noscript|svg|iframe)[^>]*>.*?</(script|style|noscript|svg|iframe)>`)
	reBlockTags   = regexp.MustCompile(`(?i)</?(p|div|section|article|header|footer|main|li|tr|br|hr|h[1-6]|pre|blockquote)[^>]*>`)
	reAnyTag      = regexp.MustCompile(`(?s)<[^>]+>`)
	reMultiBlank  = regexp.MustCompile(`\n{3,}`)
)

func extractHTMLTitle(doc string) string {
	m := reTitle.FindStringSubmatch(doc)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(html.UnescapeString(reAnyTag.ReplaceAllString(m[1], "")))
}

func htmlToMarkdown(doc string) string {
	s := reStripBlocks.ReplaceAllString(doc, "\n")
	s = reBlockTags.ReplaceAllString(s, "\n")
	s = reAnyTag.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	lines := strings.Split(s, "\n")
	var out []string
	for _, line := range lines {
		clean := strings.Join(strings.Fields(line), " ")
		if clean != "" {
			out = append(out, clean)
		}
	}
	return reMultiBlank.ReplaceAllString(strings.Join(out, "\n\n"), "\n\n")
}
