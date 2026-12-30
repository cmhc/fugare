package api

import (
	"net"
	"net/http"
	"strings"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/version"
)

// maxEnrollmentTokenTTLSeconds bounds the optional ttl_seconds request field
// when creating an enrollment token (30 days).
const maxEnrollmentTokenTTLSeconds = application.MaxEnrollmentTokenTTLSeconds

// RegisterCoreAPI registers the core server, enrollment token, settings, and
// audit routes on the Server's mux. It should be called before the handler is
// served (for example during main route assembly).
func (s *Server) RegisterCoreAPI() {
	mux := s.Mux()
	enrollmentTokenService := s.tokenSvc
	mux.HandleFunc("GET /api/servers", s.handleListServers)
	mux.HandleFunc("GET /api/servers/{id}", s.handleGetServer)

	mux.HandleFunc("GET /api/enrollment-tokens", s.handleListEnrollmentTokens)
	mux.HandleFunc("POST /api/enrollment-tokens", s.handleCreateEnrollmentToken(enrollmentTokenService))
	mux.HandleFunc("GET /api/enrollment-tokens/{id}", s.handleGetEnrollmentToken)
	mux.HandleFunc("DELETE /api/enrollment-tokens/{id}", s.handleRevokeEnrollmentToken(enrollmentTokenService))

	mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", s.handlePutSettings)
	mux.HandleFunc("POST /api/settings/llm/models", s.handleListLLMModels)

	mux.HandleFunc("GET /api/audit", s.handleListAudit)
}

// --- Servers ---

type serversListResponse struct {
	Servers      []serverView `json:"servers"`
	AgentVersion string       `json:"agent_version"`
}

type serverDetailResponse struct {
	serverView
	AgentVersion string `json:"agent_version"`
}

func (s *Server) handleListServers(w http.ResponseWriter, r *http.Request) {
	servers, err := s.queries.ListServers(r.Context())
	if err != nil {
		writeServiceError(w, r, "list servers", err)
		return
	}
	WriteJSON(w, http.StatusOK, serversListResponse{Servers: newServerViews(servers), AgentVersion: version.String()})
}

func (s *Server) handleGetServer(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		WriteError(w, protocol.ErrCodeNotFound, "server not found")
		return
	}
	srv, err := s.queries.GetServer(r.Context(), id)
	if err != nil {
		writeServiceError(w, r, "get server", err)
		return
	}
	WriteJSON(w, http.StatusOK, serverDetailResponse{serverView: newServerView(srv), AgentVersion: version.String()})
}

// --- Enrollment tokens ---

type enrollmentTokensListResponse struct {
	Tokens []enrollmentTokenView `json:"tokens"`
}

type createEnrollmentTokenRequest struct {
	TTLSeconds *int `json:"ttl_seconds"`
}

// enrollmentTokenCreatedResponse is returned once when an enrollment token is
// created. Token is the one-time plaintext and is never returned again.
// CenterURL and InstallScriptURL are the fields needed to display the install
// command (curl -fsSL '<install_script_url>' | sudo sh -s -- --center-url
// '<center_url>' --token '<token>').
type enrollmentTokenCreatedResponse struct {
	issuedEnrollmentTokenView
	CenterURL        string `json:"center_url"`
	InstallScriptURL string `json:"install_script_url"`
}

func (s *Server) handleListEnrollmentTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.queries.ListEnrollmentTokens(r.Context())
	if err != nil {
		writeServiceError(w, r, "list enrollment tokens", err)
		return
	}
	WriteJSON(w, http.StatusOK, enrollmentTokensListResponse{Tokens: newEnrollmentTokenViews(tokens)})
}

func (s *Server) handleGetEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		WriteError(w, protocol.ErrCodeNotFound, "enrollment token not found")
		return
	}
	tok, err := s.queries.GetEnrollmentToken(r.Context(), id)
	if err != nil {
		writeServiceError(w, r, "get enrollment token", err)
		return
	}
	WriteJSON(w, http.StatusOK, newEnrollmentTokenView(tok))
}

func (s *Server) handleCreateEnrollmentToken(tokenService *application.EnrollmentTokenService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req createEnrollmentTokenRequest
		if err := decodeOptionalJSON(r, &req); err != nil {
			WriteError(w, protocol.ErrCodeValidationError, "invalid enrollment token request: "+err.Error())
			return
		}

		user, ok := requireUser(w, r)
		if !ok {
			return
		}

		issued, err := tokenService.Create(r.Context(), application.CreateEnrollmentTokenInput{
			TTLSeconds: req.TTLSeconds,
			Actor:      user.Username,
			RemoteIP:   requestRemoteIP(r),
		})
		if err != nil {
			writeServiceError(w, r, "create enrollment token", err)
			return
		}

		centerURL := requestCenterURL(r)
		WriteJSON(w, http.StatusCreated, enrollmentTokenCreatedResponse{
			issuedEnrollmentTokenView: newIssuedEnrollmentTokenView(issued),
			CenterURL:                 centerURL,
			InstallScriptURL:          centerURL + "/install.sh",
		})
	}
}

func (s *Server) handleRevokeEnrollmentToken(tokenService *application.EnrollmentTokenService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := requireUser(w, r)
		if !ok {
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		if id == "" {
			WriteError(w, protocol.ErrCodeNotFound, "enrollment token not found")
			return
		}

		after, err := tokenService.Revoke(r.Context(), application.RevokeEnrollmentTokenInput{
			ID:       id,
			Actor:    user.Username,
			RemoteIP: requestRemoteIP(r),
		})
		if err != nil {
			writeServiceError(w, r, "revoke enrollment token", err)
			return
		}
		WriteJSON(w, http.StatusOK, newEnrollmentTokenView(after))
	}
}

// --- Helpers ---

func requestRemoteIP(r *http.Request) string {
	addr := strings.TrimSpace(r.RemoteAddr)
	if addr == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		return host
	}
	return addr
}

func requestCenterURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); proto == "http" || proto == "https" {
		scheme = proto
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = "localhost:8080"
	}
	return scheme + "://" + host
}
