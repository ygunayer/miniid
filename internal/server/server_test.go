package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/crewjam/saml"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/selgesel/miniid/internal/store"
)

type env struct {
	t      *testing.T
	ts     *httptest.Server
	mgmt   *httptest.Server
	srv    *Server
	other  *store.Realm
	st     *store.Store
	realm  *store.Realm
	secret string
}

const (
	testAPIKey  = "test-management-key-0123456789"
	testEncKey  = "test-encryption-key-0123456789abcdef"
	appRedirect = "https://app.test/callback"
	alicePW     = "correct horse battery"
)

func setup(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"), testEncKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	// A second, empty realm for cross-realm checks.
	other, err := st.CreateRealm(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	realm, err := st.CreateRealm(ctx, "lab", "Lab")
	if err != nil {
		t.Fatal(err)
	}
	alice := &store.User{RealmID: realm.ID, Username: "alice", Email: "alice@example.com", EmailVerified: true,
		FirstName: "Alice", LastName: "Liddell", Groups: []string{"admins", "music"}}
	if err := st.CreateUser(ctx, alice, alicePW); err != nil {
		t.Fatal(err)
	}
	secret, err := st.CreateClient(ctx, &store.Client{RealmID: realm.ID, ClientID: "homelab-oidc", Protocol: store.ProtocolOIDC,
		RedirectURIs: []string{appRedirect}, PostLogoutRedirectURIs: []string{"https://app.test/"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateClient(ctx, &store.Client{RealmID: realm.ID, ClientID: "spa", Protocol: store.ProtocolOIDC,
		RedirectURIs: []string{appRedirect}}, false); err != nil {
		t.Fatal(err)
	}

	var h http.Handler
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	t.Cleanup(ts.Close)
	pu, _ := url.Parse(ts.URL)
	srv, err := New(st, Config{PublicURL: pu}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	h = srv.Handler()
	mgmt := httptest.NewServer(srv.ManagementHandler(testAPIKey))
	t.Cleanup(mgmt.Close)
	return &env{t: t, ts: ts, mgmt: mgmt, srv: srv, other: other, st: st, realm: realm, secret: secret}
}

// browser returns a client with a cookie jar that does not follow
// redirects off the test server (so we can read the code from them).
func (e *env) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	host := strings.TrimPrefix(e.ts.URL, "http://")
	return &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Host != host {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

var (
	csrfRe     = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	returnToRe = regexp.MustCompile(`name="return_to" value="([^"]+)"`)
)

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return string(b)
}

// login fills in the login form shown by resp and returns the final response.
func (e *env) login(c *http.Client, resp *http.Response, realm, user, pw string) *http.Response {
	t := e.t
	t.Helper()
	page := body(t, resp)
	m, rt := csrfRe.FindStringSubmatch(page), returnToRe.FindStringSubmatch(page)
	if m == nil || rt == nil {
		t.Fatalf("no login form (status %d): %s", resp.StatusCode, page)
	}
	resp, err := c.PostForm(e.ts.URL+"/realms/"+realm+"/login", url.Values{
		"csrf": {m[1]}, "return_to": {html.UnescapeString(rt[1])}, "username": {user}, "password": {pw},
	})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func pkce() (verifier, challenge string) {
	verifier = store.RandomToken(48)
	h := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(h[:])
}

func (e *env) authURL(clientID string, extra url.Values) string {
	v := url.Values{"client_id": {clientID}, "redirect_uri": {appRedirect}, "response_type": {"code"},
		"scope": {"openid profile email groups"}, "state": {"st4te"}, "nonce": {"n0nce"}}
	for k, vals := range extra {
		v[k] = vals
	}
	return e.ts.URL + "/realms/lab/protocol/openid-connect/auth?" + v.Encode()
}

func callbackParams(t *testing.T, resp *http.Response) url.Values {
	t.Helper()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected redirect to app, got %d: %s", resp.StatusCode, body(t, resp))
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if !strings.HasPrefix(loc.String(), appRedirect) {
		t.Fatalf("redirected to %s", loc)
	}
	return loc.Query()
}

func (e *env) tokenRequest(form url.Values, user, pass string) (int, map[string]any) {
	req, _ := http.NewRequest("POST", e.ts.URL+"/realms/lab/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (e *env) verifyIDToken(tok string) map[string]any {
	t := e.t
	t.Helper()
	resp, err := http.Get(e.ts.URL + "/realms/lab/protocol/openid-connect/certs")
	if err != nil {
		t.Fatal(err)
	}
	var set jose.JSONWebKeySet
	json.NewDecoder(resp.Body).Decode(&set)
	resp.Body.Close()
	obj, err := jose.ParseSigned(tok, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	keys := set.Key(obj.Signatures[0].Header.KeyID)
	if len(keys) != 1 {
		t.Fatalf("kid %q not in JWKS", obj.Signatures[0].Header.KeyID)
	}
	payload, err := obj.Verify(keys[0].Key)
	if err != nil {
		t.Fatalf("id_token signature: %v", err)
	}
	var claims map[string]any
	json.Unmarshal(payload, &claims)
	return claims
}

func TestDiscovery(t *testing.T) {
	e := setup(t)
	resp, err := http.Get(e.ts.URL + "/realms/lab/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	json.NewDecoder(resp.Body).Decode(&d)
	if d["issuer"] != e.ts.URL+"/realms/lab" || d["token_endpoint"] != e.ts.URL+"/realms/lab/protocol/openid-connect/token" {
		t.Fatalf("bad discovery: %v", d)
	}
	if r, _ := http.Get(e.ts.URL + "/realms/nope/.well-known/openid-configuration"); r.StatusCode != 404 {
		t.Fatalf("unknown realm: %d", r.StatusCode)
	}
}

func TestOIDCAuthorizationCodeFlow(t *testing.T) {
	e := setup(t)
	c := e.browser()

	// Not signed in: the auth endpoint sends us to the login page.
	resp, err := c.Get(e.authURL("homelab-oidc", nil))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp.Request.URL.Path, "/realms/lab/login") {
		t.Fatalf("expected login page, at %s", resp.Request.URL)
	}

	// Wrong password first.
	bad := e.login(c, resp, "lab", "alice", "nope-nope")
	if bad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad password: %d", bad.StatusCode)
	}
	resp = e.login(c, bad, "lab", "alice", alicePW)
	q := callbackParams(t, resp)
	if q.Get("state") != "st4te" || q.Get("code") == "" || q.Get("iss") != e.ts.URL+"/realms/lab" {
		t.Fatalf("callback params: %v", q)
	}

	// Wrong secret is rejected.
	if status, _ := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {appRedirect}}, "homelab-oidc", "wrong"); status != 401 {
		t.Fatalf("wrong secret: %d", status)
	}
	// client_secret_post works.
	status, tok := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {appRedirect},
		"client_id": {"homelab-oidc"}, "client_secret": {e.secret}}, "", "")
	if status != 200 {
		t.Fatalf("token: %d %v", status, tok)
	}
	claims := e.verifyIDToken(tok["id_token"].(string))
	for k, want := range map[string]any{"iss": e.ts.URL + "/realms/lab", "aud": "homelab-oidc", "nonce": "n0nce",
		"email": "alice@example.com", "preferred_username": "alice", "name": "Alice Liddell"} {
		if claims[k] != want {
			t.Errorf("claim %s = %v, want %v", k, claims[k], want)
		}
	}
	if g, _ := claims["groups"].([]any); len(g) != 2 {
		t.Errorf("groups claim: %v", claims["groups"])
	}
	if claims["at_hash"] != halfHash(tok["access_token"].(string)) {
		t.Errorf("at_hash mismatch")
	}

	// The code is single-use.
	if status, _ := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {appRedirect}}, "homelab-oidc", e.secret); status != 400 {
		t.Fatalf("code reuse: %d", status)
	}

	// Userinfo with the access token; an ID token must not be accepted.
	ui := func(at string) (int, map[string]any) {
		req, _ := http.NewRequest("GET", e.ts.URL+"/realms/lab/protocol/openid-connect/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+at)
		r, _ := http.DefaultClient.Do(req)
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		r.Body.Close()
		return r.StatusCode, m
	}
	if st, info := ui(tok["access_token"].(string)); st != 200 || info["email"] != "alice@example.com" || info["sub"] != claims["sub"] {
		t.Fatalf("userinfo: %d %v", st, info)
	}
	if st, _ := ui(tok["id_token"].(string)); st != 401 {
		t.Fatalf("userinfo accepted an ID token: %d", st)
	}

	// Refresh rotates the refresh token.
	status, tok2 := e.tokenRequest(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, "homelab-oidc", e.secret)
	if status != 200 || tok2["refresh_token"] == tok["refresh_token"] {
		t.Fatalf("refresh: %d %v", status, tok2)
	}
	if status, _ := e.tokenRequest(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, "homelab-oidc", e.secret); status != 400 {
		t.Fatalf("old refresh token reused: %d", status)
	}

	// SSO: a second authorization needs no login; prompt=none works.
	resp, _ = c.Get(e.authURL("homelab-oidc", url.Values{"prompt": {"none"}}))
	if callbackParams(t, resp).Get("code") == "" {
		t.Fatal("prompt=none with a session gave no code")
	}

	// prompt=login forces the login form even with a session.
	resp, _ = c.Get(e.authURL("homelab-oidc", url.Values{"prompt": {"login"}}))
	if !strings.Contains(resp.Request.URL.Path, "/login") {
		t.Fatalf("prompt=login did not show login, at %s", resp.Request.URL)
	}
	resp = e.login(c, resp, "lab", "alice", alicePW)
	freshCode := callbackParams(t, resp).Get("code")
	if freshCode == "" {
		t.Fatal("no code after prompt=login")
	}
	// prompt=login replaced the session, so tok2 now belongs to an ended
	// session; logging out by hint needs a token for the current one.
	_, tok3 := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {freshCode}, "redirect_uri": {appRedirect}}, "homelab-oidc", e.secret)
	if tok3["id_token"] == nil {
		t.Fatalf("no tokens for the fresh code: %v", tok3)
	}

	// RP-initiated logout with id_token_hint ends the session and its tokens.
	lo := e.ts.URL + "/realms/lab/protocol/openid-connect/logout?" + url.Values{
		"id_token_hint": {tok3["id_token"].(string)}, "post_logout_redirect_uri": {"https://app.test/"}, "state": {"x"}}.Encode()
	resp, _ = c.Get(lo)
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "https://app.test/?state=x" {
		t.Fatalf("logout: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if status, _ := e.tokenRequest(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok3["refresh_token"].(string)}}, "homelab-oidc", e.secret); status != 400 {
		t.Fatalf("refresh after logout: %d", status)
	}
	resp, _ = c.Get(e.authURL("homelab-oidc", url.Values{"prompt": {"none"}}))
	if callbackParams(t, resp).Get("error") != "login_required" {
		t.Fatal("prompt=none after logout should be login_required")
	}
}

func TestOIDCRejections(t *testing.T) {
	e := setup(t)
	c := e.browser()

	// Unregistered redirect URI: error page, never a redirect.
	resp, _ := c.Get(strings.Replace(e.authURL("homelab-oidc", nil), url.QueryEscape(appRedirect), url.QueryEscape("https://evil.test/cb"), 1))
	if resp.StatusCode != 400 {
		t.Fatalf("bad redirect_uri: %d", resp.StatusCode)
	}
	// Public client without PKCE.
	resp, _ = c.Get(e.authURL("spa", nil))
	if callbackParams(t, resp).Get("error") != "invalid_request" {
		t.Fatal("public client without PKCE was allowed")
	}
	// Missing openid scope.
	resp, _ = c.Get(e.authURL("homelab-oidc", url.Values{"scope": {"profile"}}))
	if callbackParams(t, resp).Get("error") != "invalid_scope" {
		t.Fatal("missing openid scope was allowed")
	}
	// Login page refuses off-site return_to.
	resp, _ = c.Get(e.ts.URL + "/realms/lab/login?return_to=//evil.test/x")
	if b := body(t, resp); strings.Contains(b, "evil.test") {
		t.Fatal("login page kept an off-site return_to")
	}
}

func TestOIDCPublicClientPKCE(t *testing.T) {
	e := setup(t)
	c := e.browser()
	verifier, challenge := pkce()
	resp, _ := c.Get(e.authURL("spa", url.Values{"code_challenge": {challenge}, "code_challenge_method": {"S256"}}))
	resp = e.login(c, resp, "lab", "alice", alicePW)
	code := callbackParams(t, resp).Get("code")

	if status, _ := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {appRedirect},
		"client_id": {"spa"}, "code_verifier": {store.RandomToken(48)}}, "", ""); status != 400 {
		t.Fatalf("wrong verifier accepted: %d", status)
	}
	// The failed attempt consumed the code; get a new one.
	resp, _ = c.Get(e.authURL("spa", url.Values{"code_challenge": {challenge}, "code_challenge_method": {"S256"}}))
	code = callbackParams(t, resp).Get("code")
	status, tok := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {appRedirect},
		"client_id": {"spa"}, "code_verifier": {verifier}}, "", "")
	if status != 200 || tok["id_token"] == nil {
		t.Fatalf("PKCE exchange: %d %v", status, tok)
	}
}

func itoa(n int64) string    { return strings.TrimSpace(strings.Replace(jsonNum(n), "\n", "", -1)) }
func jsonNum(n int64) string { b, _ := json.Marshal(n); return string(b) }

var samlFormRe = regexp.MustCompile(`name="SAMLResponse" value="([^"]+)"`)

func TestSAMLFlow(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	const spEntity = "https://wiki.test/saml/metadata"
	const acs = "https://wiki.test/saml/acs"
	if _, err := e.st.CreateClient(ctx, &store.Client{RealmID: e.realm.ID, ClientID: spEntity, Protocol: store.ProtocolSAML,
		RedirectURIs: []string{acs}, SAMLNameID: store.NameIDEmail}, false); err != nil {
		t.Fatal(err)
	}

	// Fetch the IdP metadata like a real SP would.
	resp, err := http.Get(e.ts.URL + "/realms/lab/protocol/saml/descriptor")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("metadata: %v %d", err, resp.StatusCode)
	}
	var idpMeta saml.EntityDescriptor
	if err := xml.Unmarshal([]byte(body(t, resp)), &idpMeta); err != nil {
		t.Fatal(err)
	}
	acsURL, _ := url.Parse(acs)
	metaURL, _ := url.Parse(spEntity)
	sp := saml.ServiceProvider{EntityID: spEntity, AcsURL: *acsURL, MetadataURL: *metaURL, IDPMetadata: &idpMeta,
		AllowIDPInitiated: false}

	authReq, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := authReq.Redirect("relay-123", &sp)
	if err != nil {
		t.Fatal(err)
	}

	c := e.browser()
	resp, _ = c.Get(redirect.String())
	if !strings.Contains(resp.Request.URL.Path, "/login") {
		t.Fatalf("expected login page, at %s (%d)", resp.Request.URL, resp.StatusCode)
	}
	resp = e.login(c, resp, "lab", "alice", alicePW)
	page := body(t, resp)
	m := samlFormRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no SAMLResponse form (%d): %s", resp.StatusCode, page)
	}
	if !strings.Contains(page, `value="relay-123"`) {
		t.Error("RelayState not passed through")
	}

	// Validate the response with the SP library, as the application would.
	form := url.Values{"SAMLResponse": {html.UnescapeString(m[1])}, "RelayState": {"relay-123"}}
	req := httptest.NewRequest("POST", acs, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.ParseForm()
	assertion, err := sp.ParseResponse(req, []string{authReq.ID})
	if err != nil {
		var ie *saml.InvalidResponseError
		if errors.As(err, &ie) {
			t.Fatalf("SP rejected response: %v (%v)", ie.PrivateErr, err)
		}
		t.Fatalf("SP rejected response: %v", err)
	}
	if assertion.Subject.NameID.Value != "alice@example.com" {
		t.Errorf("NameID = %q", assertion.Subject.NameID.Value)
	}
	attrs := map[string][]string{}
	for _, st := range assertion.AttributeStatements {
		for _, a := range st.Attributes {
			for _, v := range a.Values {
				attrs[a.Name] = append(attrs[a.Name], v.Value)
			}
		}
	}
	if len(attrs["groups"]) != 2 || attrs["username"][0] != "alice" || attrs["email"][0] != "alice@example.com" {
		t.Errorf("attributes: %v", attrs)
	}

	// A second SP login reuses the session (no login form).
	authReq2, _ := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	redirect2, _ := authReq2.Redirect("", &sp)
	resp, _ = c.Get(redirect2.String())
	if !samlFormRe.MatchString(body(t, resp)) {
		t.Fatal("SSO session was not reused for SAML")
	}

	// Unknown SP is refused.
	other := sp
	other.EntityID = "https://unknown.test/"
	authReq3, _ := other.MakeAuthenticationRequest(other.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	redirect3, _ := authReq3.Redirect("", &other)
	resp, _ = c.Get(redirect3.String())
	if resp.StatusCode == 200 && samlFormRe.MatchString(body(t, resp)) {
		t.Fatal("unknown SP got an assertion")
	}
}
