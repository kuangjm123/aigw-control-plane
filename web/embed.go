// Package web embeds the static Web Console UI assets.
package web

import (
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
)

//go:embed static
var assets embed.FS

// ConsoleCSP enforces strict script-src 'self' (no inline scripts or event handlers)
// while allowing same-origin /deepseek-chat/ iframe embedding and Playground calls
// to user-configured data-plane URLs.
const ConsoleCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self' data:; connect-src *; frame-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"

func init() {
	// Guard against broken Windows registry MIME mappings that can serve .js as text/plain
	// and cause browsers to reject native ES modules.
	_ = mime.AddExtensionType(".js", "application/javascript; charset=utf-8")
	_ = mime.AddExtensionType(".mjs", "application/javascript; charset=utf-8")
	_ = mime.AddExtensionType(".css", "text/css; charset=utf-8")
	_ = mime.AddExtensionType(".svg", "image/svg+xml")
}

// Handler serves the embedded Web Console SPA with explicit MIME types and security headers.
func Handler() http.Handler {
	sub, err := fs.Sub(assets, "static")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(sub))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleanPath := path.Clean("/" + r.URL.Path)
		if strings.Contains(cleanPath, "..") {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}

		// Security headers for the control-plane console.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", ConsoleCSP)
		w.Header().Set("Cache-Control", "no-cache")

		// Enforce UTF-8 MIME types explicitly before http.FileServer writes headers.
		switch strings.ToLower(path.Ext(cleanPath)) {
		case ".js", ".mjs":
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		case ".css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
		case ".svg":
			w.Header().Set("Content-Type", "image/svg+xml")
		}

		fileServer.ServeHTTP(w, r)
	})
}
