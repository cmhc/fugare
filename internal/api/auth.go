package api

import (
	"encoding/base64"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/version"
)

type loginRequest struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	CaptchaID   string `json:"captcha_id"`
	CaptchaCode string `json:"captcha_code"`
}

type loginResponse struct {
	User      userView `json:"user"`
	CSRFToken string   `json:"csrf_token"`
}

type captchaResponse struct {
	CaptchaID string `json:"captcha_id"`
	Image     string `json:"image"`
	ExpiresIn int64  `json:"expires_in"`
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func (s *Server) registerAuthRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/auth/captcha", s.handleCaptcha)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/auth/me", s.handleMe)
	mux.HandleFunc("POST /api/auth/password", s.handleChangePassword(s.admin))
}

func (s *Server) handleCaptcha(w http.ResponseWriter, r *http.Request) {
	ch, err := s.Config.Captcha.Issue()
	if err != nil {
		log.Printf("api: issue captcha: %v", err)
		WriteError(w, protocol.ErrCodeInternal, "internal server error")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	WriteJSON(w, http.StatusOK, captchaResponse{
		CaptchaID: ch.ID,
		Image:     "data:image/png;base64," + base64.StdEncoding.EncodeToString(ch.ImagePNG),
		ExpiresIn: ch.ExpiresIn,
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	WriteJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"version": version.String(),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, protocol.ErrCodeValidationError, "invalid login request: "+err.Error())
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		WriteError(w, protocol.ErrCodeValidationError, "username and password are required")
		return
	}
	if strings.TrimSpace(req.CaptchaID) == "" || strings.TrimSpace(req.CaptchaCode) == "" {
		WriteError(w, protocol.ErrCodeCaptchaInvalid, "captcha is required")
		return
	}
	if !s.Config.Captcha.Verify(req.CaptchaID, req.CaptchaCode) {
		WriteError(w, protocol.ErrCodeCaptchaInvalid, "captcha is invalid or expired")
		return
	}

	user, err := s.auth.Authenticate(r.Context(), req.Username, req.Password)
	if err != nil {
		writeServiceError(w, r, "authenticate user", err)
		return
	}

	token, sess, err := s.auth.CreateSession(r.Context(), user.ID, user.PasswordHash, user.Username, requestRemoteIP(r))
	if err != nil {
		writeServiceError(w, r, "create session", err)
		return
	}

	http.SetCookie(w, sessionCookie(token, sess.ExpiresAt, isHTTPSRequest(r)))
	WriteJSON(w, http.StatusOK, loginResponse{User: newUserView(user), CSRFToken: sess.CSRFToken})
}

// isHTTPSRequest reports whether the request reached the server over HTTPS,
// directly or through a TLS-terminating proxy.
func isHTTPSRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	return strings.EqualFold(proto, "https")
}

func sessionCookie(token string, expiresAtMS int64, secure bool) *http.Cookie {
	cookie := &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(application.DefaultSessionTTL / time.Second),
	}
	if expiresAtMS > 0 {
		cookie.Expires = time.UnixMilli(expiresAtMS)
	}
	return cookie
}

func clearSessionCookie(secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	token, ok := SessionTokenFromContext(r.Context())
	if !ok || token == "" {
		token = sessionTokenFromRequest(r)
	}
	actor, userID := "", ""
	if user, ok := UserFromContext(r.Context()); ok {
		actor, userID = user.Username, user.ID
	}
	if err := s.auth.DeleteSession(r.Context(), token, actor, userID, requestRemoteIP(r)); err != nil {
		writeServiceError(w, r, "delete session", err)
		return
	}
	http.SetCookie(w, clearSessionCookie(isHTTPSRequest(r)))
	WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleChangePassword verifies the current password, stores the new argon2id
// hash, invalidates every session of the administrator, and clears the session
// cookie so the client must sign in again with the new password.
func (s *Server) handleChangePassword(adminService *application.AdminService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := requireUser(w, r)
		if !ok {
			return
		}

		var req changePasswordRequest
		if err := DecodeJSON(r, &req); err != nil {
			WriteError(w, protocol.ErrCodeValidationError, "invalid password change request: "+err.Error())
			return
		}

		err := adminService.ChangePassword(r.Context(), application.ChangePasswordInput{
			UserID:          user.ID,
			CurrentPassword: req.CurrentPassword,
			NewPassword:     req.NewPassword,
			Actor:           user.Username,
			RemoteIP:        requestRemoteIP(r),
		})
		if err != nil {
			writeServiceError(w, r, "change password", err)
			return
		}

		http.SetCookie(w, clearSessionCookie(isHTTPSRequest(r)))
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	user, ok := requireUser(w, r)
	if !ok {
		return
	}
	sess, ok := SessionFromContext(r.Context())
	if !ok {
		WriteError(w, protocol.ErrCodeUnauthenticated, "authentication required")
		return
	}
	WriteJSON(w, http.StatusOK, loginResponse{User: newUserView(user), CSRFToken: sess.CSRFToken})
}
