// Package server serves the login pages and OIDC and SAML endpoints, and the
// management API with its health check on a separate handler.
package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/crewjam/saml"

	"github.com/selgesel/miniid/internal/store"
)

type Config struct {
	// PublicURL is the externally visible base URL, e.g. https://id.example.com.
	PublicURL *url.URL
	// TrustProxy makes the rate limiter use X-Forwarded-For for client IPs.
	TrustProxy bool
}

type Server struct {
	store   *store.Store
	cfg     Config
	limiter *limiter
	// passwordChecks counts login attempts that reached password verification.
	passwordChecks atomic.Int64
	log            *slog.Logger
	// macKey signs short-lived values the server hands out and reads back
	// (re-authentication markers). It is random per process.
	macKey []byte
	// SAML state between a request and the login that answers it.
	samlReplay  *ttlCache[struct{}]
	samlPending *ttlCache[url.Values]
	samlForce   *ttlCache[forceRecord]
	spMetadata  *ttlCache[*saml.EntityDescriptor]
}

// mac returns a hex HMAC-SHA256 over the parts, separated unambiguously.
func (s *Server) mac(parts ...string) string {
	h := hmac.New(sha256.New, s.macKey)
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s;", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func init() {
	// The login form sits between the SAML AuthnRequest and the response, so
	// give people more than crewjam's default 90 seconds to type a password.
	saml.MaxIssueDelay = 15 * time.Minute
}

func New(st *store.Store, cfg Config, log *slog.Logger) (*Server, error) {
	cfg.PublicURL.Path = strings.TrimRight(cfg.PublicURL.Path, "/")
	s := &Server{store: st, cfg: cfg, limiter: newLimiter(), log: log, macKey: randomKey(),
		samlReplay: newTTLCache[struct{}](100000), samlPending: newTTLCache[url.Values](1000),
		samlForce: newTTLCache[forceRecord](10000), spMetadata: newTTLCache[*saml.EntityDescriptor](1000)}
	return s, nil
}

// Run periodically removes expired rows until ctx ends.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		if err := s.store.Cleanup(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("cleanup", "err", err)
		}
		s.limiter.prune()
		s.samlReplay.prune()
		s.samlPending.prune()
		s.samlForce.prune()
		s.spMetadata.prune()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /assets/", assetHandler())

	// Shared login, account and logout pages.
	mux.HandleFunc("GET /realms/{realm}/login", s.realm(s.loginPage))
	mux.HandleFunc("POST /realms/{realm}/login", s.realm(s.loginSubmit))
	mux.HandleFunc("GET /realms/{realm}/account", s.realm(s.accountPage))
	mux.HandleFunc("POST /realms/{realm}/account/password", s.realm(s.accountPassword))
	mux.HandleFunc("/realms/{realm}/logout", s.realm(s.logout))

	// The realm's admin pages, for its administrators.
	s.adminRoutes(mux)

	// OpenID Connect.
	const oidc = "/realms/{realm}/protocol/openid-connect"
	mux.HandleFunc("GET /realms/{realm}/.well-known/openid-configuration", s.realm(s.discovery))
	mux.HandleFunc(oidc+"/auth", s.realm(s.authorize))
	mux.HandleFunc("POST "+oidc+"/token", s.realm(s.token))
	mux.HandleFunc(oidc+"/userinfo", s.realm(s.userinfo))
	mux.HandleFunc("GET "+oidc+"/certs", s.realm(s.jwks))
	mux.HandleFunc("POST "+oidc+"/revoke", s.realm(s.revoke))
	mux.HandleFunc(oidc+"/logout", s.realm(s.logout))

	// SAML 2.0.
	mux.HandleFunc("GET /realms/{realm}/protocol/saml/descriptor", s.realm(s.samlMetadata))
	mux.HandleFunc("/realms/{realm}/protocol/saml", s.realm(s.samlSSO))

	return s.accessLog("http", nil, securityHeaders(mux))
}

const maxFormBody = 1 << 20

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		// No browser-facing request needs a large body (SAML POSTs have a
		// tighter limit of their own).
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
		}
		next.ServeHTTP(w, r)
	})
}

type realmHandler func(w http.ResponseWriter, r *http.Request, realm *store.Realm)

// realm resolves the {realm} path value and 404s if it does not exist.
func (s *Server) realm(h realmHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		realm, err := s.store.RealmByName(r.Context(), r.PathValue("realm"))
		if errors.Is(err, store.ErrNotFound) {
			note(r, "error", "no such realm")
			http.NotFound(w, r)
			return
		} else if err != nil {
			s.serverError(w, r, err)
			return
		}
		h(w, r, realm)
	}
}

func (s *Server) issuer(realm *store.Realm) string {
	return s.cfg.PublicURL.String() + "/realms/" + realm.Name
}

func (s *Server) secureCookies() bool { return s.cfg.PublicURL.Scheme == "https" }

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		// The proxy appends the address it saw to whatever the client sent,
		// so only the rightmost entry is trustworthy (one proxy hop).
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			last := xff[len(xff)-1]
			if ip := strings.TrimSpace(last[strings.LastIndex(last, ",")+1:]); ip != "" {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// errorPage shows msg to the user. The realm and msg also go into the
// request's log line; add details for the log with note before calling it.
func (s *Server) errorPage(w http.ResponseWriter, r *http.Request, status int, realm *store.Realm, msg string) {
	note(r, "realm", realm.Name, "error", msg)
	s.render(w, r, status, "error", pageData{Title: "Error", Realm: realm, Error: msg})
}

func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	note(r, "err", err)
	http.Error(w, "internal server error", http.StatusInternalServerError)
}

// safeReturnTo accepts only same-origin absolute paths, so the login page
// cannot be used as an open redirect.
func safeReturnTo(p string) (string, bool) {
	if p == "" || p[0] != '/' || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n") {
		return "", false
	}
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "", false
	}
	return p, true
}

func randomKey() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}
