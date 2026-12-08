package server

// These tests come from a security review. Each "Fixed" comment describes
// an issue as it was found (in the present tense of the code at the time)
// and the test now guards the fix; "Held up" tests cover attacks that
// already failed during the review.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/selgesel/miniid/internal/store"
)

// secTokens signs user in with a fresh browser and returns the browser and
// the token response for the confidential client "homelab-oidc".
func (e *env) secTokens(user, pw string) (*http.Client, map[string]any) {
	e.t.Helper()
	c := e.browser()
	resp, err := c.Get(e.authURL("homelab-oidc", nil))
	if err != nil {
		e.t.Fatal(err)
	}
	resp = e.login(c, resp, "lab", user, pw)
	code := callbackParams(e.t, resp).Get("code")
	status, tok := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {appRedirect}}, "homelab-oidc", e.secret)
	if status != 200 {
		e.t.Fatalf("token exchange: %d %v", status, tok)
	}
	return c, tok
}

func noFollow() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (e *env) userinfoStatus(realm, tok string) int {
	req, _ := http.NewRequest("GET", e.ts.URL+"/realms/"+realm+"/protocol/openid-connect/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	r.Body.Close()
	return r.StatusCode
}

// ---------------------------------------------------------------------------
// Fixed: _miniid_after is an attacker-controllable request parameter that
// replaces (rather than narrows) the prompt=login / max_age decision.
// oidc.go:161-167.

func TestOIDCSecurity_ForceAfterBypassesPromptLogin(t *testing.T) {
	e := setup(t)
	c, _ := e.secTokens("alice", alicePW)

	// Sanity: prompt=login alone forces the login form.
	resp, _ := c.Get(e.authURL("homelab-oidc", url.Values{"prompt": {"login"}}))
	if !strings.Contains(resp.Request.URL.Path, "/login") {
		t.Fatalf("precondition: prompt=login did not show login (%d)", resp.StatusCode)
	}
	body(t, resp)

	// Attack: add _miniid_after=0 and the session is accepted silently.
	resp, _ = c.Get(e.authURL("homelab-oidc", url.Values{"prompt": {"login"}, forceAfterParam: {"0"}}))
	if resp.StatusCode == http.StatusFound && strings.HasPrefix(resp.Header.Get("Location"), appRedirect) &&
		callbackParams(t, resp).Get("code") != "" {
		t.Fatalf("prompt=login bypassed with %s=0; code issued without re-authentication", forceAfterParam)
	}
}

func TestOIDCSecurity_ForceAfterBypassesMaxAge(t *testing.T) {
	e := setup(t)
	c, _ := e.secTokens("alice", alicePW)

	// Sanity: max_age=0 requires a fresh login.
	resp, _ := c.Get(e.authURL("homelab-oidc", url.Values{"max_age": {"0"}}))
	if !strings.Contains(resp.Request.URL.Path, "/login") {
		t.Fatalf("precondition: max_age=0 did not show login (%d)", resp.StatusCode)
	}
	body(t, resp)

	resp, _ = c.Get(e.authURL("homelab-oidc", url.Values{"max_age": {"0"}, forceAfterParam: {"0"}}))
	if resp.StatusCode == http.StatusFound && strings.HasPrefix(resp.Header.Get("Location"), appRedirect) &&
		callbackParams(t, resp).Get("code") != "" {
		t.Fatalf("max_age bypassed with %s=0; code issued without re-authentication", forceAfterParam)
	}
}

// ---------------------------------------------------------------------------
// Fixed: any valid (even expired) ID token of the realm counts as a valid
// id_token_hint, regardless of whose session is being ended.
// oidc.go:517-528 and 553.

func TestOIDCSecurity_LogoutHintOfAnotherUserLogsOutVictim(t *testing.T) {
	e := setup(t)
	if err := e.st.CreateUser(context.Background(), &store.User{RealmID: e.realm.ID, Username: "mallory",
		Email: "mallory@example.com"}, "mallory-password"); err != nil {
		t.Fatal(err)
	}
	// The attacker gets an ID token for their own account.
	_, mtok := e.secTokens("mallory", "mallory-password")
	attackerHint := mtok["id_token"].(string)

	// Victim is signed in.
	victim, _ := e.secTokens("alice", alicePW)

	// Attacker lures the victim's browser (top-level GET, so SameSite=Lax
	// cookies are sent) to the logout endpoint with the attacker's own hint.
	resp, _ := victim.Get(e.ts.URL + "/realms/lab/protocol/openid-connect/logout?" +
		url.Values{"id_token_hint": {attackerHint}}.Encode())
	page := body(t, resp)

	resp, _ = victim.Get(e.authURL("homelab-oidc", url.Values{"prompt": {"none"}}))
	if callbackParams(t, resp).Get("error") == "login_required" {
		t.Fatalf("victim was signed out without confirmation using another user's id_token_hint (page: %.80q)", page)
	}
}

// ---------------------------------------------------------------------------
// Fixed: codes and refresh tokens are deleted before checking that they
// belong to the authenticated client, so any client (including a public one
// that needs no credentials) can destroy another client's grant.
// oidc.go:295-301, 316-322; store/sessions.go ConsumeAuthCode/ConsumeRefreshToken.

func TestOIDCSecurity_ForeignClientBurnsAuthCode(t *testing.T) {
	e := setup(t)
	c := e.browser()
	resp, _ := c.Get(e.authURL("homelab-oidc", nil))
	resp = e.login(c, resp, "lab", "alice", alicePW)
	code := callbackParams(t, resp).Get("code")

	// Attacker who saw the code (logs, Referer, history) presents it as the
	// public client "spa" with no credentials at all.
	if st, _ := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {appRedirect},
		"client_id": {"spa"}, "code_verifier": {store.RandomToken(48)}}, "", ""); st != 400 {
		t.Fatalf("foreign client redeemed code: %d", st)
	}
	if st, tok := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {appRedirect}}, "homelab-oidc", e.secret); st != 200 {
		t.Fatalf("legitimate client could no longer redeem its code after a foreign client tried it: %d %v", st, tok)
	}
}

func TestOIDCSecurity_ForeignClientBurnsRefreshToken(t *testing.T) {
	e := setup(t)
	_, tok := e.secTokens("alice", alicePW)
	rt := tok["refresh_token"].(string)

	if st, _ := e.tokenRequest(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {"spa"}}, "", ""); st != 400 {
		t.Fatalf("foreign client used refresh token: %d", st)
	}
	if st, out := e.tokenRequest(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "homelab-oidc", e.secret); st != 200 {
		t.Fatalf("legitimate client's refresh token was destroyed by an unauthenticated foreign client: %d %v", st, out)
	}
}

// ---------------------------------------------------------------------------
// Held up: attacks that already failed during the review.

func TestOIDCSecurity_RedirectURIVariantsRejected(t *testing.T) {
	e := setup(t)
	c := noFollow()
	for _, ru := range []string{
		"https://app.test/callback/", "https://APP.test/callback", "https://app.test/Callback",
		"https://app.test/callback?x=1", "https://app.test/callback#x", "https://evil.test@app.test/callback",
		"https://app.test@evil.test/callback", "https://app.test/callback/../callback", "https://app.test/%63allback",
		"https://app.test:443/callback", "http://app.test/callback", "https://app.test/callback%00", " https://app.test/callback",
	} {
		v := url.Values{"redirect_uri": {ru}}
		resp, err := c.Get(e.authURL("homelab-oidc", v))
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode != 400 || resp.Header.Get("Location") != "" {
			t.Errorf("redirect_uri %q: %d -> %s", ru, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	// Omitted redirect_uri defaults to the single registered URI only.
	resp, _ := c.Get(e.ts.URL + "/realms/lab/protocol/openid-connect/auth?client_id=homelab-oidc&response_type=code&scope=openid")
	if loc := resp.Header.Get("Location"); resp.StatusCode == 302 && !strings.HasPrefix(loc, "/realms/lab/login") {
		t.Errorf("omitted redirect_uri went to %s", loc)
	}
}

func TestOIDCSecurity_LoginReturnToStaysOnSite(t *testing.T) {
	e := setup(t)
	for _, rt := range []string{"//evil.test", "/\\evil.test", "/\t/evil.test", "/%2F/evil.test", "/./\\/evil.test",
		"/../../evil.test", "/.//evil.test", "https://evil.test", "/\r\nLocation: https://evil.test", "///evil.test"} {
		c := e.browser()
		resp, _ := c.Get(e.ts.URL + "/realms/lab/login")
		page := body(t, resp)
		csrf := csrfRe.FindStringSubmatch(page)[1]
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, err := c.PostForm(e.ts.URL+"/realms/lab/login", url.Values{"csrf": {csrf}, "return_to": {rt},
			"username": {"alice"}, "password": {alicePW}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		loc := resp.Header.Get("Location")
		u, _ := url.Parse(loc)
		if u == nil || u.Host != "" || strings.HasPrefix(loc, "//") || strings.HasPrefix(loc, "/\\") {
			t.Errorf("return_to %q redirected to %q", rt, loc)
		}
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestOIDCSecurity_JWTForgeriesRejected(t *testing.T) {
	e := setup(t)
	_, tok := e.secTokens("alice", alicePW)
	at := tok["access_token"].(string)
	parts := strings.Split(at, ".")
	var hdr map[string]any
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	json.Unmarshal(hb, &hdr)
	kid := hdr["kid"].(string)
	payload := parts[1]

	// alg=none
	none := b64([]byte(`{"alg":"none","typ":"at+jwt","kid":"`+kid+`"}`)) + "." + payload + "."
	// HS256 keyed with the realm's public key (classic alg confusion)
	keys, _ := e.st.SigningKeys(context.Background(), e.realm.ID)
	pub, _ := x509.MarshalPKIXPublicKey(&keys[0].Private.PublicKey)
	hsHead := b64([]byte(`{"alg":"HS256","typ":"at+jwt","kid":"` + kid + `"}`))
	m := hmac.New(sha256.New, pub)
	m.Write([]byte(hsHead + "." + payload))
	hs := hsHead + "." + payload + "." + b64(m.Sum(nil))
	// Attacker's own RSA key with the realm kid
	ak, _ := rsa.GenerateKey(rand.Reader, 2048)
	sig, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: ak, KeyID: kid}},
		(&jose.SignerOptions{}).WithType("at+jwt"))
	pl, _ := base64.RawURLEncoding.DecodeString(payload)
	obj, _ := sig.Sign(pl)
	forged, _ := obj.CompactSerialize()
	// Embedded jwk header
	sig2, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: ak},
		(&jose.SignerOptions{EmbedJWK: true}).WithType("at+jwt"))
	obj2, _ := sig2.Sign(pl)
	embedded, _ := obj2.CompactSerialize()
	// ID token re-wrapped as JWS JSON with an unprotected typ override
	id := strings.Split(tok["id_token"].(string), ".")
	jsonForm := `{"protected":"` + id[0] + `","header":{"typ":"at+jwt"},"payload":"` + id[1] + `","signature":"` + id[2] + `"}`
	// Tampered payload
	var claims map[string]any
	json.Unmarshal(pl, &claims)
	claims["sub"] = "someone-else"
	cb, _ := json.Marshal(claims)
	tampered := parts[0] + "." + b64(cb) + "." + parts[2]

	for name, tk := range map[string]string{"none": none, "hs256": hs, "foreign-key": forged, "embedded-jwk": embedded,
		"json-typ-override": jsonForm, "tampered": tampered, "id-token": tok["id_token"].(string)} {
		if st := e.userinfoStatus("lab", tk); st != 401 {
			t.Errorf("%s token accepted at userinfo: %d", name, st)
		}
	}
	if st := e.userinfoStatus("lab", at); st != 200 {
		t.Fatalf("control: real access token rejected: %d", st)
	}

	// An access token is not an acceptable id_token_hint.
	resp, _ := noFollow().Get(e.ts.URL + "/realms/lab/protocol/openid-connect/logout?" + url.Values{"id_token_hint": {at}}.Encode())
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Errorf("access token accepted as id_token_hint: %d", resp.StatusCode)
	}
}

func TestOIDCSecurity_CrossRealmTokenRejected(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	other, err := e.st.CreateRealm(ctx, "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	// Same username and client_id in the other realm.
	if err := e.st.CreateUser(ctx, &store.User{RealmID: other.ID, Username: "alice"}, alicePW); err != nil {
		t.Fatal(err)
	}
	osec, err := e.st.CreateClient(ctx, &store.Client{RealmID: other.ID, ClientID: "homelab-oidc", Protocol: store.ProtocolOIDC,
		RedirectURIs: []string{appRedirect}}, true)
	if err != nil {
		t.Fatal(err)
	}
	c, tok := e.secTokens("alice", alicePW)
	if st := e.userinfoStatus("other", tok["access_token"].(string)); st != 401 {
		t.Errorf("lab access token accepted by other realm: %d", st)
	}
	// lab refresh token at other realm's token endpoint with the other realm's client.
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}
	req, _ := http.NewRequest("POST", e.ts.URL+"/realms/other/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("homelab-oidc", osec)
	r, _ := http.DefaultClient.Do(req)
	r.Body.Close()
	if r.StatusCode == 200 {
		t.Errorf("lab refresh token redeemed in other realm")
	}
	// lab session does not satisfy other realm's authorize.
	resp, _ := c.Get(strings.Replace(e.authURL("homelab-oidc", url.Values{"prompt": {"none"}}), "/realms/lab/", "/realms/other/", 1))
	if callbackParams(t, resp).Get("error") != "login_required" {
		t.Errorf("lab session reused in other realm")
	}
	// lab id_token as hint at other realm logout.
	resp, _ = noFollow().Get(e.ts.URL + "/realms/other/protocol/openid-connect/logout?" + url.Values{"id_token_hint": {tok["id_token"].(string)}}.Encode())
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Errorf("lab id_token accepted as hint in other realm: %d", resp.StatusCode)
	}
}

func TestOIDCSecurity_ClientAuthAndGrantBinding(t *testing.T) {
	e := setup(t)
	c := e.browser()
	resp, _ := c.Get(e.authURL("homelab-oidc", nil))
	resp = e.login(c, resp, "lab", "alice", alicePW)
	_ = callbackParams(t, resp)

	newCode := func() string {
		r, _ := c.Get(e.authURL("homelab-oidc", nil))
		return callbackParams(t, r).Get("code")
	}
	cases := []struct {
		name       string
		form       url.Values
		user, pass string
	}{
		{"empty secret basic", url.Values{}, "homelab-oidc", ""},
		{"empty secret post", url.Values{"client_id": {"homelab-oidc"}, "client_secret": {""}}, "", ""},
		{"no auth", url.Values{"client_id": {"homelab-oidc"}}, "", ""},
		{"basic/post id mismatch", url.Values{"client_id": {"spa"}}, "homelab-oidc", e.secret},
		{"public client with secret", url.Values{"client_id": {"spa"}, "client_secret": {e.secret}}, "", ""},
		{"wrong redirect_uri", url.Values{"redirect_uri": {"https://app.test/other"}}, "homelab-oidc", e.secret},
	}
	for _, tc := range cases {
		f := url.Values{"grant_type": {"authorization_code"}, "code": {newCode()}}
		if tc.form.Get("redirect_uri") == "" {
			f.Set("redirect_uri", appRedirect)
		}
		for k, v := range tc.form {
			f[k] = v
		}
		if st, _ := e.tokenRequest(f, tc.user, tc.pass); st == 200 {
			t.Errorf("%s: token issued", tc.name)
		}
	}
	// Refresh cannot widen scope.
	_, tok := e.secTokens("alice", alicePW)
	if st, _ := e.tokenRequest(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)},
		"scope": {"openid offline_access admin"}}, "homelab-oidc", e.secret); st == 200 {
		t.Errorf("refresh widened scope")
	}
}

func TestOIDCSecurity_PKCEDowngradeRejected(t *testing.T) {
	e := setup(t)
	c := e.browser()
	resp, _ := c.Get(e.authURL("homelab-oidc", nil))
	e.login(c, resp, "lab", "alice", alicePW).Body.Close()

	verifier, challenge := pkce()
	// Public client may not use plain or omit the method.
	for _, v := range []url.Values{
		{"code_challenge": {verifier}, "code_challenge_method": {"plain"}},
		{"code_challenge": {verifier}},
		{"code_challenge_method": {"S256"}},
	} {
		r, _ := c.Get(e.authURL("spa", v))
		if callbackParams(t, r).Get("code") != "" {
			t.Errorf("public client got code with %v", v)
		}
	}
	// Verifier sent although no challenge was used (confidential client).
	r, _ := c.Get(e.authURL("homelab-oidc", nil))
	code := callbackParams(t, r).Get("code")
	if st, _ := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {appRedirect},
		"code_verifier": {verifier}}, "homelab-oidc", e.secret); st == 200 {
		t.Errorf("verifier accepted for code without challenge")
	}
	// S256 code redeemed without verifier.
	r, _ = c.Get(e.authURL("spa", url.Values{"code_challenge": {challenge}, "code_challenge_method": {"S256"}}))
	code = callbackParams(t, r).Get("code")
	if st, _ := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {appRedirect},
		"client_id": {"spa"}}, "", ""); st == 200 {
		t.Errorf("PKCE code redeemed without verifier")
	}
	// Sending the challenge itself as verifier for S256.
	r, _ = c.Get(e.authURL("spa", url.Values{"code_challenge": {challenge}, "code_challenge_method": {"S256"}}))
	code = callbackParams(t, r).Get("code")
	if st, _ := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {appRedirect},
		"client_id": {"spa"}, "code_verifier": {challenge}}, "", ""); st == 200 {
		t.Errorf("challenge accepted as verifier")
	}
}
