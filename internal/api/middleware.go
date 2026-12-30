package api

import (
	"context"
	"log"
	"net/http"
	"path"
	"strings"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

const (
	// SessionCookieName is the session cookie set by POST /api/auth/login.
	SessionCookieName = "fugare_session"
	// CSRFHeader is the request header carrying the session CSRF token for
	// mutating API requests.
	CSRFHeader = "X-CSRF-Token"
)

type contextKey int

const (
	contextKeyUser contextKey = iota
	contextKeySession
	contextKeySessionToken
)

// UserFromContext returns the authenticated administrator attached to ctx by
// the session middleware.
func UserFromContext(ctx context.Context) (application.User, bool) {
	u, ok := ctx.Value(contextKeyUser).(application.User)
	return u, ok
}

// requireUser returns the authenticated administrator attached by the
// session middleware, writing the standard UNAUTHENTICATED response when the
// handler is invoked outside that middleware.
func requireUser(w http.ResponseWriter, r *http.Request) (application.User, bool) {
	user, ok := UserFromContext(r.Context())
	if !ok || strings.TrimSpace(user.Username) == "" {
		WriteError(w, protocol.ErrCodeUnauthenticated, "authentication required")
		return application.User{}, false
	}
	return user, true
}

func SessionFromContext(ctx context.Context) (application.Session, bool) {
	s, ok := ctx.Value(contextKeySession).(application.Session)
	return s, ok
}

// SessionTokenFromContext returns the plaintext session token attached to ctx
// by the session middleware. It is needed to delete the session on logout.
func SessionTokenFromContext(ctx context.Context) (string, bool) {
	t, ok := ctx.Value(contextKeySessionToken).(string)
	return t, ok
}

func withAuthContext(r *http.Request, token string, sess application.Session, user application.User) *http.Request {
	ctx := r.Context()
	ctx = context.WithValue(ctx, contextKeyUser, user)
	ctx = context.WithValue(ctx, contextKeySession, sess)
	ctx = context.WithValue(ctx, contextKeySessionToken, token)
	return r.WithContext(ctx)
}

// recoverMiddleware turns panics in handlers into a 500 INTERNAL JSON error.
func recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			rec := recover()
			if rec == nil {
				return
			}
			if rec == http.ErrAbortHandler {
				panic(rec)
			}
			log.Printf("api: panic serving %s %s: %v", r.Method, r.URL.Path, rec)
			WriteError(w, protocol.ErrCodeInternal, "internal server error")
		}()
		next.ServeHTTP(w, r)
	})
}

func cleanRequestPath(p string) string {
	if p == "" {
		return "/"
	}
	return path.Clean("/" + p)
}

func isAPIPath(p string) bool {
	return p == "/api" || strings.HasPrefix(p, "/api/")
}

// hasUnsafeRequestPath reports whether the request path uses encoded
// separators/dots or dot segments. Such paths are routed by ServeMux using
// escaped segments, so they must never qualify for the public-route bypass.
func hasUnsafeRequestPath(r *http.Request) bool {
	raw := strings.ToLower(r.URL.EscapedPath())
	if strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") || strings.Contains(raw, "%2e") {
		return true
	}
	if strings.Contains(r.URL.Path, "\\") || strings.ContainsRune(r.URL.Path, 0) {
		return true
	}
	for _, seg := range strings.Split(r.URL.Path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// isPublicAPIPath reports whether an API path bypasses session and CSRF
// checks. Only health, the login captcha, login, and agent endpoints are
// public; every other /api/* route requires a valid session.
func isPublicAPIPath(p string) bool {
	switch {
	case p == "/api/health":
		return true
	case p == "/api/auth/captcha":
		return true
	case p == "/api/auth/login":
		return true
	case p == "/api/agent" || strings.HasPrefix(p, "/api/agent/"):
		return true
	default:
		return false
	}
}

// isMutatingMethod reports whether the HTTP method changes server state and
// therefore requires CSRF validation.
func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return false
	default:
		return true
	}
}

func sessionTokenFromRequest(r *http.Request) string {
	c, err := r.Cookie(SessionCookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

// authMiddleware authenticates /api/* requests using the fugare_session cookie
// and validates X-CSRF-Token on mutating requests. Public paths
// (/api/health, /api/auth/captcha, /api/auth/login, /api/agent/*) and
// non-API paths pass through unchanged.
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := cleanRequestPath(r.URL.Path)
		unsafe := hasUnsafeRequestPath(r)
		if !isAPIPath(p) || (!unsafe && isPublicAPIPath(p)) {
			next.ServeHTTP(w, r)
			return
		}

		token := sessionTokenFromRequest(r)
		if token == "" {
			WriteError(w, protocol.ErrCodeUnauthenticated, "authentication required")
			return
		}
		sess, user, err := s.auth.GetSessionWithUser(r.Context(), token)
		if err != nil {
			writeServiceError(w, r, "resolve session", err)
			return
		}

		if isMutatingMethod(r.Method) {
			csrf := r.Header.Get(CSRFHeader)
			if !application.ValidCSRF(sess, csrf) {
				WriteError(w, protocol.ErrCodeCSRFInvalid, "missing or invalid CSRF token")
				return
			}
		}

		next.ServeHTTP(w, withAuthContext(r, token, sess, user))
	})
}
