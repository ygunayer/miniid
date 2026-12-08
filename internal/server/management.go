package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/selgesel/miniid/internal/store"
)

// The management port serves a small JSON API for the CLI under /api, which
// requires the configured API key as a bearer token, and an unauthenticated
// /healthz. It listens on 127.0.0.1 only.

type mgmtRealm struct {
	Name            string `json:"name"`
	DisplayName     string `json:"display_name"`
	LoginWith       string `json:"login_with"`
	LogoURL         string `json:"logo_url"`
	CustomCSS       string `json:"custom_css"`
	Issuer          string `json:"issuer"`
	AccessTokenTTL  int64  `json:"access_token_ttl"`
	RefreshTokenTTL int64  `json:"refresh_token_ttl"`
	SessionTTL      int64  `json:"session_ttl"`
}

type mgmtClient struct {
	ClientID               string   `json:"client_id"`
	Protocol               string   `json:"protocol"`
	Name                   string   `json:"name"`
	Public                 bool     `json:"public"`
	RedirectURIs           []string `json:"redirect_uris"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
	SAMLMetadata           string   `json:"saml_metadata,omitempty"`
	SAMLNameID             string   `json:"saml_nameid,omitempty"`
	// SAMLAttributes: attribute groups released to a SAML SP; omitted on
	// create means all of them.
	SAMLAttributes *[]string `json:"saml_attributes,omitempty"`
	// Secret is set only in the response to creation or secret rotation.
	Secret string `json:"secret,omitempty"`
}

type mgmtUser struct {
	Sub           string   `json:"sub"`
	Username      string   `json:"username"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	FirstName     string   `json:"first_name"`
	LastName      string   `json:"last_name"`
	Groups        []string `json:"groups"`
	Disabled      bool     `json:"disabled"`
	IsAdmin       bool     `json:"is_admin"`
	// Password is accepted on creation only; it is never returned.
	Password string `json:"password,omitempty"`
}

func (s *Server) toMgmtRealm(r *store.Realm) mgmtRealm {
	return mgmtRealm{Name: r.Name, DisplayName: r.DisplayName, LoginWith: r.LoginWith,
		LogoURL: r.LogoURL, CustomCSS: r.CustomCSS, Issuer: s.issuer(r),
		AccessTokenTTL: int64(r.AccessTokenTTL / time.Second), RefreshTokenTTL: int64(r.RefreshTokenTTL / time.Second),
		SessionTTL: int64(r.SessionTTL / time.Second)}
}

func toMgmtClient(c *store.Client) mgmtClient {
	out := mgmtClient{ClientID: c.ClientID, Protocol: c.Protocol, Name: c.Name, Public: c.Public(),
		RedirectURIs: nonNil(c.RedirectURIs), PostLogoutRedirectURIs: nonNil(c.PostLogoutRedirectURIs),
		SAMLMetadata: c.SAMLMetadata, SAMLNameID: c.SAMLNameID}
	if c.Protocol == store.ProtocolSAML {
		attrs := nonNil(c.SAMLAttributes)
		out.SAMLAttributes = &attrs
	}
	return out
}

func toMgmtUser(u *store.User) mgmtUser {
	return mgmtUser{Sub: u.Sub, Username: u.Username, Email: u.Email, EmailVerified: u.EmailVerified,
		FirstName: u.FirstName, LastName: u.LastName, Groups: nonNil(u.Groups), Disabled: u.Disabled, IsAdmin: u.IsAdmin}
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// ManagementHandler serves the management port: the API, authenticated by
// apiKey, and the health check.
func (s *Server) ManagementHandler(apiKey string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/realms", s.mgmtListRealms)
	mux.HandleFunc("POST /api/realms", s.mgmtCreateRealm)
	mux.HandleFunc("GET /api/realms/{realm}", s.mgmtRealm(s.mgmtGetRealm))
	mux.HandleFunc("PATCH /api/realms/{realm}", s.mgmtRealm(s.mgmtUpdateRealm))
	mux.HandleFunc("DELETE /api/realms/{realm}", s.mgmtRealm(s.mgmtDeleteRealm))
	mux.HandleFunc("POST /api/realms/{realm}/rotate-key", s.mgmtRealm(s.mgmtRotateKey))
	mux.HandleFunc("GET /api/realms/{realm}/clients", s.mgmtRealm(s.mgmtListClients))
	mux.HandleFunc("POST /api/realms/{realm}/clients", s.mgmtRealm(s.mgmtCreateClient))
	mux.HandleFunc("GET /api/realms/{realm}/clients/{client}", s.mgmtRealm(s.mgmtGetClient))
	mux.HandleFunc("PATCH /api/realms/{realm}/clients/{client}", s.mgmtRealm(s.mgmtUpdateClient))
	mux.HandleFunc("DELETE /api/realms/{realm}/clients/{client}", s.mgmtRealm(s.mgmtDeleteClient))
	mux.HandleFunc("POST /api/realms/{realm}/clients/{client}/secret", s.mgmtRealm(s.mgmtRotateSecret))
	mux.HandleFunc("GET /api/realms/{realm}/users", s.mgmtRealm(s.mgmtListUsers))
	mux.HandleFunc("POST /api/realms/{realm}/users", s.mgmtRealm(s.mgmtCreateUser))
	mux.HandleFunc("GET /api/realms/{realm}/users/{user}", s.mgmtRealm(s.mgmtGetUser))
	mux.HandleFunc("PATCH /api/realms/{realm}/users/{user}", s.mgmtRealm(s.mgmtUpdateUser))
	mux.HandleFunc("DELETE /api/realms/{realm}/users/{user}", s.mgmtRealm(s.mgmtDeleteUser))
	mux.HandleFunc("PUT /api/realms/{realm}/users/{user}/password", s.mgmtRealm(s.mgmtSetPassword))
	mux.HandleFunc("POST /api/realms/{realm}/users/{user}/logout", s.mgmtRealm(s.mgmtLogoutUser))

	want := sha256.Sum256([]byte(apiKey))
	// Health checks run every few seconds: log them only when they fail.
	quiet := func(r *http.Request) bool { return r.URL.Path == "/healthz" }
	return s.accessLog("management", quiet, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path == "/healthz" {
			s.healthz(w, r)
			return
		}
		h := r.Header.Get("Authorization")
		got := ""
		if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
			got = strings.TrimSpace(h[7:])
		}
		// Compare fixed-length digests so the key length does not leak through timing.
		gotSum := sha256.Sum256([]byte(got))
		if apiKey == "" || got == "" || subtle.ConstantTimeCompare(gotSum[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="miniid-management"`)
			mgmtError(w, r, http.StatusUnauthorized, "missing or invalid API key")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		mux.ServeHTTP(w, r)
	}))
}

func mgmtError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	note(r, "error", msg)
	writeJSON(w, status, map[string]string{"error": msg})
}

// mgmtStoreError maps store errors to HTTP statuses.
func (s *Server) mgmtStoreError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		mgmtError(w, r, http.StatusNotFound, "not found")
	case errors.Is(err, store.ErrConflict):
		mgmtError(w, r, http.StatusConflict, "already exists")
	case errors.Is(err, store.ErrEmailTaken):
		mgmtError(w, r, http.StatusConflict, err.Error())
	default:
		note(r, "err", err)
		mgmtError(w, r, http.StatusInternalServerError, "internal error")
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		mgmtError(w, r, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

func (s *Server) mgmtRealm(h realmHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		realm, err := s.store.RealmByName(r.Context(), r.PathValue("realm"))
		if err != nil {
			s.mgmtStoreError(w, r, err)
			return
		}
		h(w, r, realm)
	}
}

// ---- realms ----

func (s *Server) mgmtListRealms(w http.ResponseWriter, r *http.Request) {
	realms, err := s.store.ListRealms(r.Context())
	if err != nil {
		s.mgmtStoreError(w, r, err)
		return
	}
	out := []mgmtRealm{}
	for _, rm := range realms {
		out = append(out, s.toMgmtRealm(rm))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) mgmtCreateRealm(w http.ResponseWriter, r *http.Request) {
	var in mgmtRealm
	if !decodeJSON(w, r, &in) {
		return
	}
	if in.LoginWith != "" && !store.ValidLoginWith(in.LoginWith) {
		mgmtError(w, r, http.StatusBadRequest, "login_with must be username, email or username_or_email")
		return
	}
	realm, err := s.store.CreateRealm(r.Context(), strings.TrimSpace(in.Name), strings.TrimSpace(in.DisplayName))
	if err != nil && !errors.Is(err, store.ErrConflict) {
		mgmtError(w, r, http.StatusBadRequest, err.Error())
		return
	} else if err != nil {
		s.mgmtStoreError(w, r, err)
		return
	}
	if in.LoginWith != "" && in.LoginWith != realm.LoginWith {
		realm.LoginWith = in.LoginWith
		if err := s.store.UpdateRealm(r.Context(), realm); err != nil {
			s.mgmtStoreError(w, r, err)
			return
		}
	}
	writeJSON(w, http.StatusCreated, s.toMgmtRealm(realm))
}

// mgmtUpdateRealm applies a partial update of realm settings.
func (s *Server) mgmtUpdateRealm(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	var in struct {
		DisplayName     *string `json:"display_name"`
		LoginWith       *string `json:"login_with"`
		LogoURL         *string `json:"logo_url"`
		CustomCSS       *string `json:"custom_css"`
		AccessTokenTTL  *int64  `json:"access_token_ttl"`
		RefreshTokenTTL *int64  `json:"refresh_token_ttl"`
		SessionTTL      *int64  `json:"session_ttl"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if in.DisplayName != nil {
		realm.DisplayName = strings.TrimSpace(*in.DisplayName)
	}
	if in.LoginWith != nil {
		realm.LoginWith = *in.LoginWith
	}
	if in.LogoURL != nil {
		realm.LogoURL = strings.TrimSpace(*in.LogoURL)
	}
	if in.CustomCSS != nil {
		realm.CustomCSS = *in.CustomCSS
	}
	for _, f := range []struct {
		v   *int64
		dst *time.Duration
	}{{in.AccessTokenTTL, &realm.AccessTokenTTL}, {in.RefreshTokenTTL, &realm.RefreshTokenTTL}, {in.SessionTTL, &realm.SessionTTL}} {
		if f.v != nil {
			if *f.v < 0 || *f.v > int64(store.MaxLifetime/time.Second) {
				mgmtError(w, r, http.StatusBadRequest, fmt.Sprintf("lifetimes must be between 60 and %d seconds", int64(store.MaxLifetime/time.Second)))
				return
			}
			*f.dst = time.Duration(*f.v) * time.Second
		}
	}
	if err := s.store.UpdateRealm(r.Context(), realm); err != nil {
		mgmtError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.toMgmtRealm(realm))
}

func (s *Server) mgmtGetRealm(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	writeJSON(w, http.StatusOK, s.toMgmtRealm(realm))
}

func (s *Server) mgmtDeleteRealm(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	if err := s.store.DeleteRealm(r.Context(), realm.Name); err != nil {
		s.mgmtStoreError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- clients ----

func (s *Server) mgmtFindClient(w http.ResponseWriter, r *http.Request, realm *store.Realm) *store.Client {
	c, err := s.store.ClientByClientID(r.Context(), realm.ID, r.PathValue("client"))
	if err != nil {
		s.mgmtStoreError(w, r, err)
		return nil
	}
	return c
}

func (s *Server) mgmtListClients(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	clients, err := s.store.ListClients(r.Context(), realm.ID)
	if err != nil {
		s.mgmtStoreError(w, r, err)
		return
	}
	out := []mgmtClient{}
	for _, c := range clients {
		out = append(out, toMgmtClient(c))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) mgmtCreateClient(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	var in mgmtClient
	if !decodeJSON(w, r, &in) {
		return
	}
	if in.Protocol == "" {
		in.Protocol = store.ProtocolOIDC
	}
	c := &store.Client{RealmID: realm.ID, ClientID: in.ClientID, Protocol: in.Protocol, Name: strings.TrimSpace(in.Name),
		RedirectURIs: in.RedirectURIs, PostLogoutRedirectURIs: in.PostLogoutRedirectURIs,
		SAMLMetadata: strings.TrimSpace(in.SAMLMetadata), SAMLNameID: in.SAMLNameID}
	if in.SAMLAttributes != nil {
		c.SAMLAttributes = append([]string{}, *in.SAMLAttributes...)
	}
	if c.Name == "" {
		mgmtError(w, r, http.StatusBadRequest, "name is required")
		return
	}
	if c.Protocol == store.ProtocolSAML {
		if err := ValidateSPMetadata(c.SAMLMetadata, c.ClientID); err != nil {
			mgmtError(w, r, http.StatusBadRequest, err.Error())
			return
		}
	}
	secret, err := s.store.CreateClient(r.Context(), c, !in.Public)
	if errors.Is(err, store.ErrConflict) {
		s.mgmtStoreError(w, r, err)
		return
	} else if err != nil {
		mgmtError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	out := toMgmtClient(c)
	out.Secret = secret
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) mgmtGetClient(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	if c := s.mgmtFindClient(w, r, realm); c != nil {
		writeJSON(w, http.StatusOK, toMgmtClient(c))
	}
}

func (s *Server) mgmtDeleteClient(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	c := s.mgmtFindClient(w, r, realm)
	if c == nil {
		return
	}
	if err := s.store.DeleteClient(r.Context(), realm.ID, c.ID); err != nil {
		s.mgmtStoreError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) mgmtRotateSecret(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	c := s.mgmtFindClient(w, r, realm)
	if c == nil {
		return
	}
	secret, err := s.store.RotateClientSecret(r.Context(), c)
	if err != nil {
		mgmtError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	out := toMgmtClient(c)
	out.Secret = secret
	writeJSON(w, http.StatusOK, out)
}

// ---- users ----

func (s *Server) mgmtFindUser(w http.ResponseWriter, r *http.Request, realm *store.Realm) *store.User {
	u, err := s.store.UserByUsername(r.Context(), realm.ID, r.PathValue("user"))
	if err != nil {
		s.mgmtStoreError(w, r, err)
		return nil
	}
	return u
}

func (s *Server) mgmtListUsers(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	users, err := s.store.ListUsers(r.Context(), realm.ID)
	if err != nil {
		s.mgmtStoreError(w, r, err)
		return
	}
	out := []mgmtUser{}
	for _, u := range users {
		out = append(out, toMgmtUser(u))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) mgmtCreateUser(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	var in mgmtUser
	if !decodeJSON(w, r, &in) {
		return
	}
	if in.Password == "" {
		mgmtError(w, r, http.StatusBadRequest, "password is required")
		return
	}
	u := &store.User{RealmID: realm.ID, Username: in.Username, Email: in.Email, EmailVerified: in.EmailVerified,
		FirstName: strings.TrimSpace(in.FirstName), LastName: strings.TrimSpace(in.LastName), Groups: in.Groups,
		Disabled: in.Disabled, IsAdmin: in.IsAdmin}
	if err := s.store.CreateUser(r.Context(), u, in.Password); errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrEmailTaken) {
		s.mgmtStoreError(w, r, err)
		return
	} else if err != nil {
		mgmtError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, toMgmtUser(u))
}

func (s *Server) mgmtGetUser(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	if u := s.mgmtFindUser(w, r, realm); u != nil {
		writeJSON(w, http.StatusOK, toMgmtUser(u))
	}
}

// mgmtUpdateUser applies a partial update: only fields present in the body change.
func (s *Server) mgmtUpdateUser(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	u := s.mgmtFindUser(w, r, realm)
	if u == nil {
		return
	}
	var in struct {
		Username      *string   `json:"username"`
		Email         *string   `json:"email"`
		EmailVerified *bool     `json:"email_verified"`
		FirstName     *string   `json:"first_name"`
		LastName      *string   `json:"last_name"`
		Groups        *[]string `json:"groups"`
		Disabled      *bool     `json:"disabled"`
		IsAdmin       *bool     `json:"is_admin"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = strings.TrimSpace(*v)
		}
	}
	set(&u.Username, in.Username)
	set(&u.Email, in.Email)
	set(&u.FirstName, in.FirstName)
	set(&u.LastName, in.LastName)
	if in.EmailVerified != nil {
		u.EmailVerified = *in.EmailVerified
	}
	if in.Groups != nil {
		u.Groups = *in.Groups
	}
	if in.Disabled != nil {
		u.Disabled = *in.Disabled
	}
	if in.IsAdmin != nil {
		u.IsAdmin = *in.IsAdmin
	}
	if err := s.store.UpdateUser(r.Context(), u); errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrEmailTaken) {
		s.mgmtStoreError(w, r, err)
		return
	} else if err != nil {
		mgmtError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, toMgmtUser(u))
}

func (s *Server) mgmtDeleteUser(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	u := s.mgmtFindUser(w, r, realm)
	if u == nil {
		return
	}
	if err := s.store.DeleteUser(r.Context(), realm.ID, u.ID); err != nil {
		s.mgmtStoreError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) mgmtSetPassword(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	u := s.mgmtFindUser(w, r, realm)
	if u == nil {
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if err := s.store.SetPassword(r.Context(), u, in.Password); err != nil {
		mgmtError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// healthz answers 200 when the database responds. It needs no API key, so
// container health checks and monitoring can use it.
func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		mgmtError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		note(r, "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// mgmtRotateKey makes a new signing key active. The previous key stays
// published so tokens it signed keep validating until they expire.
func (s *Server) mgmtRotateKey(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	if err := s.store.RotateSigningKey(r.Context(), realm); err != nil {
		s.serverError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// mgmtUpdateClient changes a client's settings; fields left out keep their
// values. The client ID, protocol and secret are not changed here.
func (s *Server) mgmtUpdateClient(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	c := s.mgmtFindClient(w, r, realm)
	if c == nil {
		return
	}
	var in struct {
		Name                   *string   `json:"name"`
		RedirectURIs           *[]string `json:"redirect_uris"`
		PostLogoutRedirectURIs *[]string `json:"post_logout_redirect_uris"`
		SAMLMetadata           *string   `json:"saml_metadata"`
		SAMLNameID             *string   `json:"saml_nameid"`
		SAMLAttributes         *[]string `json:"saml_attributes"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if in.Name != nil {
		if c.Name = strings.TrimSpace(*in.Name); c.Name == "" {
			mgmtError(w, r, http.StatusBadRequest, "name cannot be empty")
			return
		}
	}
	if in.RedirectURIs != nil {
		c.RedirectURIs = *in.RedirectURIs
	}
	if in.PostLogoutRedirectURIs != nil {
		c.PostLogoutRedirectURIs = *in.PostLogoutRedirectURIs
	}
	if c.Protocol == store.ProtocolSAML {
		if in.SAMLMetadata != nil {
			c.SAMLMetadata = strings.TrimSpace(*in.SAMLMetadata)
		}
		if in.SAMLNameID != nil {
			c.SAMLNameID = *in.SAMLNameID
		}
		if in.SAMLAttributes != nil {
			c.SAMLAttributes = append([]string{}, *in.SAMLAttributes...)
		}
		if err := ValidateSPMetadata(c.SAMLMetadata, c.ClientID); err != nil {
			mgmtError(w, r, http.StatusBadRequest, err.Error())
			return
		}
	} else if in.SAMLMetadata != nil || in.SAMLNameID != nil || in.SAMLAttributes != nil {
		mgmtError(w, r, http.StatusBadRequest, "SAML settings apply to SAML clients only")
		return
	}
	if err := s.store.UpdateClient(r.Context(), c); err != nil {
		mgmtError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, toMgmtClient(c))
}

// mgmtLogoutUser ends the user's sessions and revokes their refresh tokens.
func (s *Server) mgmtLogoutUser(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	u := s.mgmtFindUser(w, r, realm)
	if u == nil {
		return
	}
	if err := s.store.RevokeUser(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
