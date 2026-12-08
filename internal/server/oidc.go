package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/selgesel/miniid/internal/store"
	"github.com/selgesel/miniid/internal/ui/views"
)

var supportedScopes = []string{"openid", "profile", "email", "groups", "offline_access"}

const (
	authCodeTTL  = time.Minute
	accessTokTyp = "at+jwt"
	// forceAfterParam carries a server-signed re-authentication marker
	// across the login redirect, to honour prompt=login and max_age: it names
	// the session the user had (if any) when sent to log in, so only a newer
	// session satisfies it. See reauthMarker.
	forceAfterParam = "_miniid_after"
	reauthMarkerTTL = 15 * time.Minute
)

func (s *Server) discovery(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	iss := s.issuer(realm)
	base := iss + "/protocol/openid-connect"
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                     iss,
		"authorization_endpoint":                     base + "/auth",
		"token_endpoint":                             base + "/token",
		"userinfo_endpoint":                          base + "/userinfo",
		"jwks_uri":                                   base + "/certs",
		"end_session_endpoint":                       base + "/logout",
		"revocation_endpoint":                        base + "/revoke",
		"response_types_supported":                   []string{"code"},
		"response_modes_supported":                   []string{"query"},
		"grant_types_supported":                      []string{"authorization_code", "refresh_token"},
		"subject_types_supported":                    []string{"public"},
		"id_token_signing_alg_values_supported":      []string{"RS256"},
		"scopes_supported":                           supportedScopes,
		"token_endpoint_auth_methods_supported":      []string{"client_secret_basic", "client_secret_post", "none"},
		"revocation_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":           []string{"S256"},
		"claims_supported": []string{"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "azp", "at_hash",
			"preferred_username", "name", "given_name", "family_name", "email", "email_verified", "groups"},
		"claims_parameter_supported":                     false,
		"request_parameter_supported":                    false,
		"request_uri_parameter_supported":                false,
		"authorization_response_iss_parameter_supported": true,
	})
}

func (s *Server) jwks(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	keys, err := s.store.SigningKeys(r.Context(), realm.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	set := jose.JSONWebKeySet{}
	for _, k := range keys {
		set.Keys = append(set.Keys, jose.JSONWebKey{
			Key: &k.Private.PublicKey, KeyID: k.KID, Algorithm: string(jose.RS256), Use: "sig",
			Certificates: nil,
		})
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, set)
}

// ---- authorization endpoint ----

func (s *Server) authorize(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.errorPage(w, r, http.StatusBadRequest, realm, "Malformed authorization request.")
		return
	}
	q := r.Form
	clientID := q.Get("client_id")
	if clientID == "" {
		// Usually someone opened the endpoint directly: sign-in starts at
		// the application, which adds client_id and the other parameters.
		s.errorPage(w, r, http.StatusBadRequest, realm,
			"This sign-in request has no client_id. Start signing in from the application instead of opening this address directly.")
		return
	}
	note(r, "client_id", clientID)
	client, err := s.store.ClientByClientID(r.Context(), realm.ID, clientID)
	if errors.Is(err, store.ErrNotFound) {
		s.errorPage(w, r, http.StatusBadRequest, realm, "Unknown client.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	if client.Protocol != store.ProtocolOIDC {
		note(r, "reason", "the client is a SAML client")
		s.errorPage(w, r, http.StatusBadRequest, realm, "Unknown client.")
		return
	}
	redirectURI := q.Get("redirect_uri")
	if redirectURI == "" && len(client.RedirectURIs) == 1 {
		redirectURI = client.RedirectURIs[0]
	}
	if !client.HasRedirectURI(redirectURI) {
		note(r, "redirect_uri", redirectURI, "registered", strings.Join(client.RedirectURIs, " "))
		s.errorPage(w, r, http.StatusBadRequest, realm, "The redirect URI is not registered for this client.")
		return
	}

	// From here on, errors go back to the client.
	state := q.Get("state")
	fail := func(code, desc string) {
		note(r, "realm", realm.Name, "oauth_error", code, "description", desc)
		v := url.Values{"error": {code}, "iss": {s.issuer(realm)}}
		if desc != "" {
			v.Set("error_description", desc)
		}
		if state != "" {
			v.Set("state", state)
		}
		http.Redirect(w, r, appendQuery(redirectURI, v), http.StatusFound)
	}

	if q.Get("request") != "" || q.Get("request_uri") != "" {
		fail("request_not_supported", "request objects are not supported")
		return
	}
	if q.Get("response_type") != "code" {
		fail("unsupported_response_type", "only response_type=code is supported")
		return
	}
	if rm := q.Get("response_mode"); rm != "" && rm != "query" {
		fail("invalid_request", "only response_mode=query is supported")
		return
	}
	scopes := strings.Fields(q.Get("scope"))
	if !slices.Contains(scopes, "openid") {
		fail("invalid_scope", "the openid scope is required")
		return
	}
	var granted []string
	for _, sc := range scopes {
		if slices.Contains(supportedScopes, sc) && !slices.Contains(granted, sc) {
			granted = append(granted, sc)
		}
	}
	// PKCE: S256 only ("plain" protects nothing against an attacker who can
	// read the authorization request). Required for public clients.
	challenge, method := q.Get("code_challenge"), q.Get("code_challenge_method")
	if challenge != "" && method != "S256" {
		fail("invalid_request", "code_challenge_method must be S256")
		return
	}
	if method != "" && challenge == "" {
		fail("invalid_request", "code_challenge is missing")
		return
	}
	if challenge != "" && !validChallenge(challenge) {
		fail("invalid_request", "code_challenge must be a base64url SHA-256 hash")
		return
	}
	if client.Public() && challenge == "" {
		fail("invalid_request", "public clients must use PKCE with S256")
		return
	}

	prompt := strings.Fields(q.Get("prompt"))
	sess, user := s.currentSession(r, realm)
	maxAge := -1
	if v := q.Get("max_age"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			fail("invalid_request", "max_age must be a non-negative integer")
			return
		}
		maxAge = n
	}
	needLogin := sess == nil || slices.Contains(prompt, "login") ||
		(maxAge >= 0 && time.Since(sess.AuthTime) > time.Duration(maxAge)*time.Second)
	if needLogin && sess != nil && s.checkReauthMarker(realm, q.Get(forceAfterParam), sess) {
		// We sent the user to log in for this request and this session was
		// created by that login.
		needLogin = false
	}
	if needLogin {
		if slices.Contains(prompt, "none") {
			fail("login_required", "")
			return
		}
		ret := url.Values{}
		for k, v := range q {
			if k != "prompt" && k != forceAfterParam {
				ret[k] = v
			}
		}
		ret.Set(forceAfterParam, s.reauthMarker(realm, sess))
		returnTo := "/realms/" + realm.Name + "/protocol/openid-connect/auth?" + ret.Encode()
		login := loginURL(realm, returnTo)
		if hint := q.Get("login_hint"); hint != "" {
			login += "&login_hint=" + url.QueryEscape(hint)
		}
		http.Redirect(w, r, login, http.StatusFound)
		return
	}

	code, err := s.store.CreateAuthCode(r.Context(), &store.AuthCode{
		ClientPK: client.ID, UserID: user.ID, SessionHash: sess.IDHash, RedirectURI: redirectURI,
		Scope: strings.Join(granted, " "), Nonce: q.Get("nonce"), CodeChallenge: challenge, CodeChallengeMethod: method,
		AuthTime: sess.AuthTime, ExpiresAt: time.Now().Add(authCodeTTL),
	})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	v := url.Values{"code": {code}, "iss": {s.issuer(realm)}}
	if state != "" {
		v.Set("state", state)
	}
	http.Redirect(w, r, appendQuery(redirectURI, v), http.StatusFound)
}

// ---- token endpoint ----

type oauthError struct {
	status int
	code   string
	desc   string
}

func (e *oauthError) Error() string { return e.code + ": " + e.desc }

func tokenError(w http.ResponseWriter, r *http.Request, e *oauthError) {
	note(r, "oauth_error", e.code, "description", e.desc)
	if e.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="miniid"`)
	}
	writeJSON(w, e.status, map[string]string{"error": e.code, "error_description": e.desc})
}

// authenticateClient implements client_secret_basic, client_secret_post and
// none (public clients).
func (s *Server) authenticateClient(r *http.Request, realm *store.Realm) (*store.Client, *oauthError) {
	invalid := &oauthError{http.StatusUnauthorized, "invalid_client", "client authentication failed"}
	id, secret, basic := r.BasicAuth()
	if basic {
		// RFC 6749 §2.3.1: credentials are form-urlencoded before Basic encoding.
		var err1, err2 error
		id, err1 = url.QueryUnescape(id)
		secret, err2 = url.QueryUnescape(secret)
		if err1 != nil || err2 != nil {
			note(r, "reason", "malformed Basic credentials")
			return nil, invalid
		}
		if fid := r.PostFormValue("client_id"); fid != "" && fid != id {
			note(r, "reason", "client_id in the body differs from the Basic credentials")
			return nil, invalid
		}
	} else {
		id, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	if id == "" {
		note(r, "reason", "no client_id")
		return nil, invalid
	}
	note(r, "realm", realm.Name, "client_id", id)
	client, err := s.store.ClientByClientID(r.Context(), realm.ID, id)
	if err != nil || client.Protocol != store.ProtocolOIDC {
		note(r, "reason", "unknown client")
		return nil, invalid
	}
	if client.Public() {
		if secret != "" {
			note(r, "reason", "a public client sent a secret")
			return nil, invalid
		}
		return client, nil
	}
	if !client.CheckSecret(secret) {
		note(r, "reason", "wrong or missing client secret")
		return nil, invalid
	}
	return client, nil
}

func (s *Server) token(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if err := r.ParseForm(); err != nil {
		tokenError(w, r, &oauthError{http.StatusBadRequest, "invalid_request", "malformed body"})
		return
	}
	client, oerr := s.authenticateClient(r, realm)
	if oerr != nil {
		tokenError(w, r, oerr)
		return
	}
	var resp map[string]any
	switch r.PostFormValue("grant_type") {
	case "authorization_code":
		resp, oerr = s.grantAuthCode(r, realm, client)
	case "refresh_token":
		resp, oerr = s.grantRefresh(r, realm, client)
	default:
		oerr = &oauthError{http.StatusBadRequest, "unsupported_grant_type", "use authorization_code or refresh_token"}
	}
	if oerr != nil {
		tokenError(w, r, oerr)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func invalidGrant(desc string) *oauthError {
	return &oauthError{http.StatusBadRequest, "invalid_grant", desc}
}

func (s *Server) grantAuthCode(r *http.Request, realm *store.Realm, client *store.Client) (map[string]any, *oauthError) {
	code, err := s.store.ConsumeAuthCode(r.Context(), r.PostFormValue("code"), client.ID)
	if err != nil {
		return nil, invalidGrant("the code is invalid, expired or already used")
	}
	if code.ClientPK != client.ID {
		return nil, invalidGrant("the code was issued to another client")
	}
	if ru := r.PostFormValue("redirect_uri"); ru != code.RedirectURI && !(ru == "" && len(client.RedirectURIs) == 1) {
		return nil, invalidGrant("redirect_uri does not match the authorization request")
	}
	if code.CodeChallenge != "" {
		if !verifyPKCE(code.CodeChallenge, code.CodeChallengeMethod, r.PostFormValue("code_verifier")) {
			return nil, invalidGrant("PKCE verification failed")
		}
	} else if r.PostFormValue("code_verifier") != "" {
		return nil, invalidGrant("code_verifier sent but no code_challenge was used")
	}
	return s.issueTokens(r, realm, client, code.UserID, code.SessionHash, code.Scope, code.Scope, code.Nonce, code.AuthTime)
}

func (s *Server) grantRefresh(r *http.Request, realm *store.Realm, client *store.Client) (map[string]any, *oauthError) {
	rt, err := s.store.ConsumeRefreshToken(r.Context(), r.PostFormValue("refresh_token"), client.ID)
	if err != nil {
		return nil, invalidGrant("the refresh token is invalid or expired")
	}
	if rt.ClientPK != client.ID {
		return nil, invalidGrant("the refresh token was issued to another client")
	}
	scope := rt.Scope
	if req := strings.Fields(r.PostFormValue("scope")); len(req) > 0 {
		have := strings.Fields(rt.Scope)
		for _, sc := range req {
			if !slices.Contains(have, sc) {
				return nil, &oauthError{http.StatusBadRequest, "invalid_scope", "cannot widen scope on refresh"}
			}
		}
		scope = strings.Join(req, " ")
	}
	// A narrower request scopes only these tokens; the new refresh token
	// keeps the original grant.
	return s.issueTokens(r, realm, client, rt.UserID, rt.SessionHash, scope, rt.Scope, rt.Nonce, rt.AuthTime)
}

func verifyPKCE(challenge, method, verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	if method != "S256" {
		return false
	}
	h := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(h[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

func (s *Server) issueTokens(r *http.Request, realm *store.Realm, client *store.Client, userID int64, sessionHash, scope, grantScope, nonce string, authTime time.Time) (map[string]any, *oauthError) {
	ctx := r.Context()
	// Tokens live only as long as the browser session they came from, so
	// signing out (or disabling the user) cuts off refreshes too.
	if ok, err := s.store.SessionExists(ctx, sessionHash); err != nil || !ok {
		return nil, invalidGrant("the session has ended")
	}
	user, err := s.store.UserByID(ctx, realm.ID, userID)
	if err != nil || user.Disabled {
		return nil, invalidGrant("the user is no longer active")
	}
	signer, err := s.signer(r, realm)
	if err != nil {
		s.log.Error("load signing key", "err", err)
		return nil, &oauthError{http.StatusInternalServerError, "server_error", "signing key unavailable"}
	}
	now := time.Now()
	iss := s.issuer(realm)
	scopes := strings.Fields(scope)

	at := map[string]any{
		"iss": iss, "sub": user.Sub, "aud": client.ClientID, "azp": client.ClientID, "client_id": client.ClientID,
		"iat": now.Unix(), "exp": now.Add(realm.AccessTokenTTL).Unix(), "jti": store.RandomToken(16),
		"scope": scope, "sid": sessionHash[:32],
	}
	accessToken, err := signer.sign(at, accessTokTyp)
	if err != nil {
		return nil, &oauthError{http.StatusInternalServerError, "server_error", "could not sign token"}
	}

	// An ID token only when openid is in scope (a refresh may narrow it away).
	idToken := ""
	if slices.Contains(scopes, "openid") {
		id := userClaims(user, scopes)
		id["iss"], id["aud"], id["azp"] = iss, client.ClientID, client.ClientID
		id["iat"], id["exp"], id["auth_time"] = now.Unix(), now.Add(realm.AccessTokenTTL).Unix(), authTime.Unix()
		id["sid"] = sessionHash[:32]
		id["at_hash"] = halfHash(accessToken)
		if nonce != "" {
			id["nonce"] = nonce
		}
		if idToken, err = signer.sign(id, "JWT"); err != nil {
			return nil, &oauthError{http.StatusInternalServerError, "server_error", "could not sign token"}
		}
	}

	refresh, err := s.store.CreateRefreshToken(ctx, &store.RefreshToken{
		ClientPK: client.ID, UserID: user.ID, SessionHash: sessionHash, Scope: grantScope, Nonce: nonce,
		AuthTime: authTime, ExpiresAt: now.Add(realm.RefreshTokenTTL),
	})
	if err != nil {
		return nil, &oauthError{http.StatusInternalServerError, "server_error", "could not store token"}
	}
	out := map[string]any{
		"access_token":       accessToken,
		"token_type":         "Bearer",
		"expires_in":         int64(realm.AccessTokenTTL / time.Second),
		"refresh_token":      refresh,
		"refresh_expires_in": int64(realm.RefreshTokenTTL / time.Second),
		"scope":              scope,
	}
	if idToken != "" {
		out["id_token"] = idToken
	}
	return out, nil
}

// userClaims returns the identity claims the granted scopes allow.
func userClaims(u *store.User, scopes []string) map[string]any {
	c := map[string]any{"sub": u.Sub}
	if slices.Contains(scopes, "profile") {
		c["preferred_username"] = u.Username
		if n := u.FullName(); n != "" {
			c["name"] = n
		} else {
			c["name"] = u.Username
		}
		if u.FirstName != "" {
			c["given_name"] = u.FirstName
		}
		if u.LastName != "" {
			c["family_name"] = u.LastName
		}
	}
	if slices.Contains(scopes, "email") && u.Email != "" {
		c["email"] = u.Email
		c["email_verified"] = u.EmailVerified
	}
	if slices.Contains(scopes, "groups") {
		g := u.Groups
		if g == nil {
			g = []string{}
		}
		c["groups"] = g
	}
	return c
}

func halfHash(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return base64.RawURLEncoding.EncodeToString(h[:len(h)/2])
}

// ---- userinfo ----

func (s *Server) userinfo(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	deny := func(code, desc string) {
		note(r, "realm", realm.Name, "oauth_error", code, "description", desc)
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error=%q, error_description=%q`, code, desc))
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": code, "error_description": desc})
	}
	tok := ""
	if h := r.Header.Get("Authorization"); len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		tok = strings.TrimSpace(h[7:])
	} else if r.Method == http.MethodPost {
		tok = r.PostFormValue("access_token")
	}
	if tok == "" {
		deny("invalid_request", "missing access token")
		return
	}
	claims, err := s.verifyJWT(r, realm, tok, accessTokTyp, false)
	if err != nil {
		deny("invalid_token", err.Error())
		return
	}
	sub, _ := claims["sub"].(string)
	user, err := s.store.UserBySub(r.Context(), realm.ID, sub)
	if err != nil || user.Disabled {
		deny("invalid_token", "unknown or disabled user")
		return
	}
	// The token outlives nothing it was issued under: once its session has
	// ended (logout, password change, user disabled), userinfo refuses it.
	if sid, _ := claims["sid"].(string); sid != "" {
		if ok, err := s.store.SessionExistsBySID(r.Context(), sid); err != nil {
			s.serverError(w, r, err)
			return
		} else if !ok {
			deny("invalid_token", "the session of this token has ended")
			return
		}
	}
	scope, _ := claims["scope"].(string)
	writeJSON(w, http.StatusOK, userClaims(user, strings.Fields(scope)))
}

// ---- revocation (RFC 7009) ----

func (s *Server) revoke(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	if err := r.ParseForm(); err != nil {
		tokenError(w, r, &oauthError{http.StatusBadRequest, "invalid_request", "malformed body"})
		return
	}
	client, oerr := s.authenticateClient(r, realm)
	if oerr != nil {
		tokenError(w, r, oerr)
		return
	}
	// Access tokens are self-contained JWTs and expire on their own; only
	// refresh tokens can be revoked. Unknown tokens are not an error.
	if err := s.store.RevokeRefreshToken(r.Context(), r.PostFormValue("token"), client.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// ---- logout (RP-initiated logout) ----

func (s *Server) logout(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.errorPage(w, r, http.StatusBadRequest, realm, "Malformed logout request.")
		return
	}
	q := r.Form
	var client *store.Client
	var hint map[string]any
	if h := q.Get("id_token_hint"); h != "" {
		// An expired ID token is still a fine hint of who is logging out.
		claims, err := s.verifyJWT(r, realm, h, "JWT", true)
		if err != nil {
			note(r, "reason", err)
			s.errorPage(w, r, http.StatusBadRequest, realm, "Invalid id_token_hint.")
			return
		}
		if aud, ok := claims["aud"].(string); ok {
			client, _ = s.store.ClientByClientID(r.Context(), realm.ID, aud)
		}
		hint = claims
	}
	if cid := q.Get("client_id"); cid != "" {
		c, err := s.store.ClientByClientID(r.Context(), realm.ID, cid)
		if err != nil || c.Protocol != store.ProtocolOIDC || (client != nil && client.ID != c.ID) {
			note(r, "client_id", cid)
			s.errorPage(w, r, http.StatusBadRequest, realm, "Unknown client.")
			return
		}
		client = c
	}
	redirect := q.Get("post_logout_redirect_uri")
	if redirect != "" {
		if client == nil || !client.HasPostLogoutRedirectURI(redirect) {
			note(r, "post_logout_redirect_uri", redirect)
			s.errorPage(w, r, http.StatusBadRequest, realm, "The post-logout redirect URI is not registered for this client.")
			return
		}
		if st := q.Get("state"); st != "" {
			redirect = appendQuery(redirect, url.Values{"state": {st}})
		}
	}

	sess, user := s.currentSession(r, realm)
	if sess != nil {
		// Without an ID token hint for this very session, ask before signing
		// out so another site cannot log users out with a hidden request (an
		// attacker's own ID token is a valid signature, but names another
		// session).
		hintValid := hint != nil && hint["sub"] == user.Sub && hint["sid"] == sess.IDHash[:32]
		confirmed := r.Method == http.MethodPost && subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.CSRF)) == 1
		if !hintValid && !confirmed {
			s.render(w, r, http.StatusOK, "logout", pageData{Title: "Sign out", Realm: realm, CSRF: sess.CSRF,
				Data: views.LogoutView{User: user, Params: q, Client: client}})
			return
		}
		if err := s.store.EndSession(r.Context(), sess.IDHash); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.log.Info("logout", "realm", realm.Name, "username", user.Username)
		s.clearSessionCookie(w, realm)
	}
	if redirect != "" {
		http.Redirect(w, r, redirect, http.StatusFound)
		return
	}
	s.render(w, r, http.StatusOK, "logged_out", pageData{Title: "Signed out", Realm: realm})
}

// ---- JWT helpers ----

type realmSigner struct {
	kid string
	key any
}

func (s *Server) signer(r *http.Request, realm *store.Realm) (*realmSigner, error) {
	keys, err := s.store.SigningKeys(r.Context(), realm.ID)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if k.Active {
			return &realmSigner{kid: k.KID, key: k.Private}, nil
		}
	}
	return nil, errors.New("realm has no active signing key")
}

func (rs *realmSigner) sign(claims map[string]any, typ string) (string, error) {
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: rs.key, KeyID: rs.kid}},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	obj, err := sig.Sign(payload)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

// verifyJWT checks the signature, issuer, type and (unless allowExpired) expiry.
func (s *Server) verifyJWT(r *http.Request, realm *store.Realm, tok, typ string, allowExpired bool) (map[string]any, error) {
	obj, err := jose.ParseSigned(tok, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(obj.Signatures) != 1 {
		return nil, errors.New("malformed token")
	}
	hdr := obj.Signatures[0].Header
	if t, _ := hdr.ExtraHeaders[jose.HeaderType].(string); !strings.EqualFold(t, typ) {
		return nil, errors.New("wrong token type")
	}
	keys, err := s.store.SigningKeys(r.Context(), realm.ID)
	if err != nil {
		return nil, err
	}
	var payload []byte
	for _, k := range keys {
		if k.KID == hdr.KeyID {
			payload, err = obj.Verify(&k.Private.PublicKey)
			break
		}
	}
	if payload == nil || err != nil {
		return nil, errors.New("bad signature")
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, errors.New("malformed claims")
	}
	if iss, _ := claims["iss"].(string); iss != s.issuer(realm) {
		return nil, errors.New("wrong issuer")
	}
	if exp, ok := claims["exp"].(float64); !allowExpired && (!ok || time.Now().Unix() >= int64(exp)) {
		return nil, errors.New("token expired")
	}
	return claims, nil
}

// ---- misc ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func appendQuery(u string, v url.Values) string {
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	return u + sep + v.Encode()
}

// reauthMarker returns a signed marker recording when the user was sent to
// log in and which session (if any) they had then: "<unix>.<tag>.<mac>".
func (s *Server) reauthMarker(realm *store.Realm, sess *store.Session) string {
	tag := s.sessionTag(sess)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	return ts + "." + tag + "." + s.mac("reauth", realm.Name, ts, tag)
}

// checkReauthMarker reports whether marker is genuine and recent, and sess
// is a session created after the marker, other than the one the user had
// when it was issued: that is, sess comes from the login the marker asked for.
func (s *Server) checkReauthMarker(realm *store.Realm, marker string, sess *store.Session) bool {
	parts := strings.Split(marker, ".")
	if len(parts) != 3 {
		return false
	}
	ts, tag, sig := parts[0], parts[1], parts[2]
	if !hmac.Equal([]byte(sig), []byte(s.mac("reauth", realm.Name, ts, tag))) {
		return false
	}
	n, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	issued := time.Unix(n, 0)
	if time.Since(issued) > reauthMarkerTTL || sess.AuthTime.Unix() < n {
		return false
	}
	return tag != s.sessionTag(sess)
}

// validChallenge reports whether c looks like an S256 code challenge: 43
// base64url characters (a SHA-256 hash).
func validChallenge(c string) bool {
	if len(c) != 43 {
		return false
	}
	for _, r := range c {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
