package api

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

// Download routes served from Config.StaticFS.
const (
	DownloadPathAgentAMD64       = "/download/fugare-agent-linux-amd64"
	DownloadPathAgentARM64       = "/download/fugare-agent-linux-arm64"
	DownloadPathAgentAMD64SHA256 = DownloadPathAgentAMD64 + ".sha256"
	DownloadPathAgentARM64SHA256 = DownloadPathAgentARM64 + ".sha256"
	InstallScriptPath            = "/install.sh"

	agentAMD64Asset = "downloads/fugare-agent-linux-amd64"
	agentARM64Asset = "downloads/fugare-agent-linux-arm64"
	installAsset    = "install.sh"
	indexAsset      = "index.html"
)

func (s *Server) registerStaticRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+DownloadPathAgentAMD64, s.handleDownload(agentAMD64Asset, "application/octet-stream"))
	mux.HandleFunc("GET "+DownloadPathAgentARM64, s.handleDownload(agentARM64Asset, "application/octet-stream"))
	mux.HandleFunc("GET "+DownloadPathAgentAMD64SHA256, s.handleDownloadSHA256(agentAMD64Asset))
	mux.HandleFunc("GET "+DownloadPathAgentARM64SHA256, s.handleDownloadSHA256(agentARM64Asset))
	mux.HandleFunc("GET "+InstallScriptPath, s.handleDownload(installAsset, "text/x-shellscript; charset=utf-8"))
	mux.HandleFunc("/", s.handleStatic)
}

// handleDownload serves a downloadable artifact from Config.StaticFS. Missing
// artifacts return 404 DOWNLOAD_NOT_BUILT.
func (s *Server) handleDownload(asset, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := fs.ReadFile(s.Config.StaticFS, asset)
		if err != nil {
			WriteError(w, protocol.ErrCodeDownloadNotBuilt, "download is not built: "+asset)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(data)
		}
	}
}

// handleDownloadSHA256 serves the lowercase hex SHA-256 of an embedded agent
// binary followed by a newline. Agents poll this endpoint to detect updates
// without downloading the binary first.
func (s *Server) handleDownloadSHA256(asset string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := fs.ReadFile(s.Config.StaticFS, asset)
		if err != nil {
			WriteError(w, protocol.ErrCodeDownloadNotBuilt, "download is not built: "+asset)
			return
		}
		sum := sha256.Sum256(data)
		body := []byte(hex.EncodeToString(sum[:]) + "\n")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(body)
		}
	}
}

// handleStatic serves files from Config.StaticFS and falls back to index.html
// for SPA client-side routes.
func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		WriteError(w, protocol.ErrCodeMethodNotAllowed, "method not allowed")
		return
	}
	clean := cleanRequestPath(r.URL.Path)
	rel := strings.TrimPrefix(clean, "/")
	if rel != "" {
		if data, ok := readStaticFile(s.Config.StaticFS, rel); ok {
			serveStaticBytes(w, r, rel, data)
			return
		}
		// Missing assets with a file extension are 404s; extensionless paths
		// are client-side SPA routes and fall back to index.html.
		if path.Ext(rel) != "" {
			WriteError(w, protocol.ErrCodeNotFound, "not found")
			return
		}
	}

	index, err := fs.ReadFile(s.Config.StaticFS, indexAsset)
	if err != nil {
		WriteError(w, protocol.ErrCodeNotFound, "web panel is not built")
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	serveStaticBytes(w, r, indexAsset, index)
}

func readStaticFile(fsys fs.FS, name string) ([]byte, bool) {
	if !fs.ValidPath(name) {
		return nil, false
	}
	info, err := fs.Stat(fsys, name)
	if err != nil || info.IsDir() {
		return nil, false
	}
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, false
	}
	return data, true
}

func serveStaticBytes(w http.ResponseWriter, r *http.Request, name string, data []byte) {
	// Panel assets are not content-hashed in their URLs, so browsers must
	// revalidate on every load. Without ETag/Cache-Control a browser can keep
	// stale ES modules after an upgrade and fail to boot against the new
	// index.html/app.js graph, leaving the loading screen stuck forever.
	sum := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	contentType := mime.TypeByExtension(path.Ext(name))
	if contentType == "" {
		if path.Base(name) == indexAsset {
			contentType = "text/html; charset=utf-8"
		} else {
			contentType = http.DetectContentType(data)
		}
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func etagMatches(header, etag string) bool {
	if header == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		candidate := strings.TrimSpace(part)
		if candidate == "*" || candidate == etag || strings.TrimPrefix(candidate, "W/") == etag {
			return true
		}
	}
	return false
}
