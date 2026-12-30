// Package api implements the center HTTP API, authentication middleware, and
// the embedded web panel and download endpoints.
//
// Each API domain registers its routes on the Server's mux (see Mux) through
// an exported Register*API method. The middleware installed by Handler
// enforces session cookie authentication and CSRF protection for all /api/*
// routes except the public ones (/api/health, /api/auth/captcha,
// /api/auth/login, and /api/agent/*).
package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"sync"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/captcha"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/webui"
)

// MaxJSONBodyBytes is the maximum size of a JSON request body accepted by
// DecodeJSON.
const MaxJSONBodyBytes = 1 << 20

// Config configures a Server. StaticFS is the filesystem used for the SPA
// panel, downloads, and install.sh. When nil, the assets embedded in
// internal/webui (//go:embed all:dist) are used. Tests can inject an
// fstest.MapFS or another test fixture.
type Config struct {
	StaticFS fs.FS
	// Captcha issues and verifies login captchas. When nil, a new in-memory
	// manager with production defaults is created for the server. Tests can
	// inject a manager with a deterministic code generator.
	Captcha *captcha.Manager
}

// Services holds the application services injected into the API server. The
// composition root constructs them from the store; the API package itself
// never imports store or builds use-case services.
type Services struct {
	Queries          *application.QueryService
	Auth             *application.AuthService
	Admin            *application.AdminService
	EnrollmentTokens *application.EnrollmentTokenService
	Settings         *application.SettingsService
}

// Server holds the shared dependencies and route mux for the center API.
// Handlers depend on application services rather than the store directly.
type Server struct {
	Config Config

	queries     *application.QueryService
	auth        *application.AuthService
	admin       *application.AdminService
	tokenSvc    *application.EnrollmentTokenService
	settingsSvc *application.SettingsService
	once        sync.Once
	mux         *http.ServeMux
	staticMux   *http.ServeMux
}

// New creates a Server from the injected application services and configuration.
func New(services Services, cfg Config) (*Server, error) {
	switch {
	case services.Queries == nil:
		return nil, errors.New("api: query service is required")
	case services.Auth == nil:
		return nil, errors.New("api: auth service is required")
	case services.Admin == nil:
		return nil, errors.New("api: admin service is required")
	case services.EnrollmentTokens == nil:
		return nil, errors.New("api: enrollment token service is required")
	case services.Settings == nil:
		return nil, errors.New("api: settings service is required")
	}
	s := &Server{
		Config:      cfg,
		queries:     services.Queries,
		auth:        services.Auth,
		admin:       services.Admin,
		tokenSvc:    services.EnrollmentTokens,
		settingsSvc: services.Settings,
	}
	if s.Config.StaticFS == nil {
		s.Config.StaticFS = webui.Dist()
	}
	if s.Config.Captcha == nil {
		s.Config.Captcha = captcha.New(captcha.Options{})
	}
	s.ensureMux()
	return s, nil
}

// Mux returns the server's route multiplexer. Later API tasks register their
// routes on it (for example via Register*API methods) before or after New as
// long as it happens before requests are served.
func (s *Server) Mux() *http.ServeMux {
	return s.ensureMux()
}

func (s *Server) ensureMux() *http.ServeMux {
	s.once.Do(func() {
		if s.Config.StaticFS == nil {
			s.Config.StaticFS = webui.Dist()
		}
		if s.Config.Captcha == nil {
			s.Config.Captcha = captcha.New(captcha.Options{})
		}
		if s.mux == nil {
			s.mux = http.NewServeMux()
		}
		if s.staticMux == nil {
			s.staticMux = http.NewServeMux()
		}
		s.registerAuthRoutes(s.mux)
		s.registerStaticRoutes(s.staticMux)
	})
	return s.mux
}

// Handler returns the HTTP handler for the server, wrapping the mux with
// panic recovery, session authentication, and CSRF validation.
func (s *Server) Handler() http.Handler {
	mux := s.ensureMux()
	return recoverMiddleware(s.authMiddleware(&rootRouter{api: mux, static: s.staticMux}))
}

// rootRouter sends /api/* requests to the method-aware API mux and everything
// else to the static/download mux. Unmatched API paths get JSON 404 and
// method mismatches on known API paths get JSON 405 METHOD_NOT_ALLOWED.
type rootRouter struct {
	api    *http.ServeMux
	static *http.ServeMux
}

func (h *rootRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !isAPIPath(r.URL.Path) {
		h.static.ServeHTTP(w, r)
		return
	}
	handler, pattern := h.api.Handler(r)
	if pattern != "" {
		h.api.ServeHTTP(w, r)
		return
	}
	probe := &probeResponseWriter{header: make(http.Header)}
	handler.ServeHTTP(probe, r)
	if probe.status == http.StatusMethodNotAllowed {
		if allow := probe.header.Get("Allow"); allow != "" {
			w.Header().Set("Allow", allow)
		}
		WriteError(w, protocol.ErrCodeMethodNotAllowed, "method not allowed")
		return
	}
	WriteError(w, protocol.ErrCodeNotFound, "API endpoint not found")
}

type probeResponseWriter struct {
	header http.Header
	status int
}

func (p *probeResponseWriter) Header() http.Header { return p.header }
func (p *probeResponseWriter) WriteHeader(status int) {
	if p.status == 0 {
		p.status = status
	}
}
func (p *probeResponseWriter) Write(b []byte) (int, error) {
	if p.status == 0 {
		p.status = http.StatusOK
	}
	return len(b), nil
}

func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if status == http.StatusNoContent || v == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

// DecodeJSON reads a single JSON value from r.Body into dst. It enforces
// MaxJSONBodyBytes and rejects empty bodies and trailing data. Callers should
// map decode errors to VALIDATION_ERROR.
func DecodeJSON(r *http.Request, dst any) error {
	return decodeJSONBody(r, dst, false)
}

// decodeOptionalJSON decodes a single JSON value into dst, allowing an empty
// request body (which leaves dst untouched).
func decodeOptionalJSON(r *http.Request, dst any) error {
	return decodeJSONBody(r, dst, true)
}

func decodeJSONBody(r *http.Request, dst any, allowEmpty bool) error {
	if r == nil || r.Body == nil {
		if allowEmpty {
			return nil
		}
		return errors.New("request body is empty")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxJSONBodyBytes+1))
	if err != nil {
		return fmt.Errorf("read request body: %w", err)
	}
	if len(body) > MaxJSONBodyBytes {
		return fmt.Errorf("request body exceeds %d bytes", MaxJSONBodyBytes)
	}
	if len(bytes.TrimSpace(body)) == 0 {
		if allowEmpty {
			return nil
		}
		return errors.New("request body is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("decode JSON body: %w", err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("request body must contain a single JSON value")
		}
		return fmt.Errorf("decode JSON body: %w", err)
	}
	return nil
}
