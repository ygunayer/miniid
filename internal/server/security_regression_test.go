package server

// Regression tests for hardening added after the security review.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/selgesel/miniid/internal/store"
)

// max_age=0 without a session needs exactly one login, and a malformed
// max_age is an error rather than silently ignored.
func TestSecurity_MaxAgeHandling(t *testing.T) {
	e := setup(t)
	c := e.browser()
	resp, _ := c.Get(e.authURL("homelab-oidc", url.Values{"max_age": {"0"}}))
	resp = e.login(c, resp, "lab", "alice", alicePW)
	if callbackParams(t, resp).Get("code") == "" {
		t.Fatalf("max_age=0 needed more than one login (at %s)", resp.Request.URL)
	}
	resp, _ = c.Get(e.authURL("homelab-oidc", url.Values{"max_age": {"abc"}}))
	if got := callbackParams(t, resp).Get("error"); got != "invalid_request" {
		t.Fatalf("max_age=abc: error %q", got)
	}
}

// A forged or tampered re-authentication marker does not satisfy prompt=login.
func TestSecurity_ForgedReauthMarker(t *testing.T) {
	e := setup(t)
	c := e.browser()
	resp, _ := c.Get(e.authURL("homelab-oidc", nil))
	resp = e.login(c, resp, "lab", "alice", alicePW)
	if callbackParams(t, resp).Get("code") == "" {
		t.Fatal("no code after login")
	}
	for _, m := range []string{"0", "9999999999.none.00", "1.none." + strings.Repeat("a", 64)} {
		resp, _ = c.Get(e.authURL("homelab-oidc", url.Values{"prompt": {"login"}, forceAfterParam: {m}}))
		if !strings.Contains(resp.Request.URL.Path, "/login") {
			t.Errorf("marker %q skipped prompt=login", m)
		}
	}
}

// Access tokens stop working at userinfo once their session has ended.
func TestSecurity_UserinfoAfterLogout(t *testing.T) {
	e := setup(t)
	c := e.browser()
	resp, _ := c.Get(e.authURL("homelab-oidc", nil))
	resp = e.login(c, resp, "lab", "alice", alicePW)
	code := callbackParams(t, resp).Get("code")
	_, tok := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {appRedirect}}, "homelab-oidc", e.secret)
	at, _ := tok["access_token"].(string)
	userinfo := func() int {
		req, _ := http.NewRequest("GET", e.ts.URL+"/realms/lab/protocol/openid-connect/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+at)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if st := userinfo(); st != 200 {
		t.Fatalf("userinfo before logout: %d", st)
	}
	resp, _ = c.Get(e.ts.URL + "/realms/lab/protocol/openid-connect/logout?" + url.Values{"id_token_hint": {tok["id_token"].(string)}}.Encode())
	body(t, resp)
	if st := userinfo(); st != 401 {
		t.Fatalf("userinfo after logout: %d (want 401)", st)
	}
}

// Redirect URIs with script-capable schemes are refused.
func TestSecurity_RedirectURISchemes(t *testing.T) {
	e := setup(t)
	for _, u := range []string{"javascript:alert(1)", "data:text/html,x", "https://user:pw@app.test/cb", "http:///nohost"} {
		st, _, _ := e.mgmtDo("POST", "/api/realms/lab/clients", testAPIKey, map[string]any{"name": "Bad", "client_id": "bad", "protocol": "oidc", "redirect_uris": []string{u}})
		if st < 400 {
			t.Errorf("redirect URI %q accepted (%d)", u, st)
		}
	}
	st, _, _ := e.mgmtDo("POST", "/api/realms/lab/clients", testAPIKey, map[string]any{"name": "Native", "client_id": "native", "protocol": "oidc", "public": true,
		"redirect_uris": []string{"com.example.app:/callback"}})
	if st != 201 {
		t.Errorf("native app custom scheme refused (%d)", st)
	}
}

// PKCE is S256 only, for confidential clients too.
func TestSecurity_PKCEPlainRefused(t *testing.T) {
	e := setup(t)
	c := e.browser()
	resp, _ := c.Get(e.authURL("homelab-oidc", url.Values{"code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"plain"}}))
	if got := callbackParams(t, resp).Get("error"); got != "invalid_request" {
		t.Fatalf("plain PKCE: error %q", got)
	}
	resp, _ = c.Get(e.authURL("homelab-oidc", url.Values{"code_challenge": {strings.Repeat("a", 43)}}))
	if got := callbackParams(t, resp).Get("error"); got != "invalid_request" {
		t.Fatalf("PKCE without method (defaults to plain): error %q", got)
	}
}

// A refresh that narrows scope away from openid gets no ID token, and the
// rotated refresh token keeps the original grant.
func TestSecurity_RefreshScopeNarrowing(t *testing.T) {
	e := setup(t)
	c := e.browser()
	resp, _ := c.Get(e.authURL("homelab-oidc", nil))
	resp = e.login(c, resp, "lab", "alice", alicePW)
	code := callbackParams(t, resp).Get("code")
	_, tok := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {appRedirect}}, "homelab-oidc", e.secret)
	_, narrow := e.tokenRequest(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}, "scope": {"profile"}}, "homelab-oidc", e.secret)
	if narrow["access_token"] == nil || narrow["id_token"] != nil {
		t.Fatalf("narrowed refresh: %v", narrow)
	}
	st, full := e.tokenRequest(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {narrow["refresh_token"].(string)}, "scope": {"openid email"}}, "homelab-oidc", e.secret)
	if st != 200 || full["id_token"] == nil {
		t.Fatalf("rotated refresh token lost the original grant: %d %v", st, full)
	}
}

// SAML SPs receive only the attribute groups configured for them.
func TestSecurity_SAMLAttributeRelease(t *testing.T) {
	e := setup(t)
	c := &store.Client{RealmID: e.realm.ID, ClientID: secWiki, Protocol: store.ProtocolSAML, SAMLNameID: store.NameIDUsername,
		RedirectURIs: []string{secWikiACS}, SAMLAttributes: []string{store.SAMLAttrUsername}}
	if _, err := e.st.CreateClient(context.Background(), c, false); err != nil {
		t.Fatal(err)
	}
	sp := secSP(t, e, "lab", secWiki, secWikiACS)
	u, _ := secRedirect(t, sp, "", nil)
	_, page := secGet(t, secLoggedIn(t, e), u)
	r := secParse(t, page)
	if r == nil || r.Assertion == nil {
		t.Fatalf("no assertion: %s", page)
	}
	if got := r.attr("username"); len(got) != 1 || got[0] != "alice" {
		t.Errorf("username attribute: %v", got)
	}
	for _, name := range []string{"email", "mail", "groups", "cn", "givenName", "sn", "eduPersonPrincipalName"} {
		if got := r.attr(name); len(got) > 0 {
			t.Errorf("attribute %s released although not configured: %v", name, got)
		}
	}
	if _, err := e.st.CreateClient(context.Background(), &store.Client{RealmID: e.realm.ID, ClientID: "https://x.test/sp",
		Protocol: store.ProtocolSAML, RedirectURIs: []string{"https://x.test/acs"}, SAMLAttributes: []string{"password_hash"}}, false); err == nil {
		t.Error("unknown attribute group accepted")
	}
}

// SHA-1 signed AuthnRequests are refused.
func TestSecurity_SAMLRejectsSHA1(t *testing.T) {
	e := setup(t)
	sp, _ := secSigningSP(t, e, "lab", secWiki, secWikiACS)
	secAddSAMLClient(t, e, e.realm, secWiki, "", store.NameIDEmail, secMetadataXML(t, sp))
	sp.SignatureMethod = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
	u, _ := secRedirect(t, sp, "", nil)
	if _, page := secGet(t, secLoggedIn(t, e), u); samlFormRe.MatchString(page) {
		t.Error("SHA-1 signed request answered")
	}
}

// Oversized SP metadata is refused.
func TestSecurity_SAMLMetadataSizeCap(t *testing.T) {
	big := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://x.test/sp"><SPSSODescriptor/>` +
		strings.Repeat("<!-- padding -->", store.MaxSAMLMetadata/16+1) + `</EntityDescriptor>`
	if err := ValidateSPMetadata(big, "https://x.test/sp"); err == nil {
		t.Error("oversized metadata accepted")
	}
}

// Under https, cookies use the __Host- prefix (Secure, Path=/, no Domain).
func TestSecurity_HostPrefixCookies(t *testing.T) {
	e := setup(t)
	pu, _ := url.Parse("https://id.example.test")
	srv, err := New(e.st, Config{PublicURL: pu}, e.srv.log)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "https://id.example.test/realms/lab/login", nil))
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("no cookie set")
	}
	for _, c := range cookies {
		if !strings.HasPrefix(c.Name, "__Host-") || !c.Secure || c.Path != "/" || c.Domain != "" {
			t.Errorf("cookie %q not a valid __Host- cookie: %+v", c.Name, c)
		}
	}
}

// IPv6 clients are rate-limited per /64.
func TestSecurity_RateLimitIPv6Bucket(t *testing.T) {
	if a, b := rateLimitIP("2001:db8:1:2::1"), rateLimitIP("2001:db8:1:2:ffff::9"); a != b {
		t.Errorf("same /64 in different buckets: %s %s", a, b)
	}
	if a, b := rateLimitIP("2001:db8:1:2::1"), rateLimitIP("2001:db8:1:3::1"); a == b {
		t.Error("different /64s share a bucket")
	}
	if got := rateLimitIP("::ffff:203.0.113.7"); got != "203.0.113.7" {
		t.Errorf("mapped IPv4: %s", got)
	}
}

// The SAML auto-POST page gets a CSP that allows exactly its inline scripts.
func TestSecurity_SAMLPostPageCSP(t *testing.T) {
	e := setup(t)
	secAddSAMLClient(t, e, e.realm, secWiki, secWikiACS, store.NameIDEmail, "")
	sp := secSP(t, e, "lab", secWiki, secWikiACS)
	u, _ := secRedirect(t, sp, "", nil)
	resp, page := secGet(t, secLoggedIn(t, e), u)
	if !samlFormRe.MatchString(page) {
		t.Fatalf("no SAML form: %s", page)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	scripts := regexp.MustCompile(`<script>(.*?)</script>`).FindAllStringSubmatch(page, -1)
	if len(scripts) == 0 {
		t.Fatal("no inline scripts found")
	}
	for _, m := range scripts {
		h := sha256.Sum256([]byte(m[1]))
		if !strings.Contains(csp, "'sha256-"+base64.StdEncoding.EncodeToString(h[:])+"'") {
			t.Errorf("CSP %q does not allow script %q", csp, m[1])
		}
	}
	if !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("CSP not restrictive: %q", csp)
	}
}

// The management API saves and updates a SAML client's attribute selection.
func TestSecurity_SAMLAttributesAPI(t *testing.T) {
	e := setup(t)
	st, obj, _ := e.mgmtDo("POST", "/api/realms/lab/clients", testAPIKey, map[string]any{"name": "Wiki", "protocol": "saml", "client_id": secWiki,
		"redirect_uris": []string{secWikiACS}, "saml_nameid": "username", "saml_attributes": []string{"username", "groups"}})
	if st != 201 {
		t.Fatalf("create: %d %v", st, obj)
	}
	cl, err := e.st.ClientByClientID(context.Background(), e.realm.ID, secWiki)
	if err != nil || strings.Join(cl.SAMLAttributes, ",") != "username,groups" {
		t.Fatalf("stored attributes: %v %v", err, cl)
	}
	st, obj, _ = e.mgmtDo("PATCH", "/api/realms/lab/clients/"+url.PathEscape(secWiki), testAPIKey, map[string]any{"saml_attributes": []string{"email"}})
	if st != 200 {
		t.Fatalf("update: %d %v", st, obj)
	}
	cl, _ = e.st.ClientByClientID(context.Background(), e.realm.ID, secWiki)
	if strings.Join(cl.SAMLAttributes, ",") != "email" || len(cl.RedirectURIs) != 1 {
		t.Fatalf("after update: %+v", cl)
	}
	if st, _, _ = e.mgmtDo("PATCH", "/api/realms/lab/clients/"+url.PathEscape(secWiki), testAPIKey, map[string]any{"saml_attributes": []string{"password"}}); st != 400 {
		t.Errorf("unknown attribute group accepted: %d", st)
	}
}

// Scripts and the realm's custom <style> element apply only from miniid
// itself or with a fresh per-response nonce that the CSP names.
func TestSecurity_PageNonce(t *testing.T) {
	e := setup(t)
	if st, _, _ := e.mgmtDo("PATCH", "/api/realms/lab", testAPIKey, map[string]any{"custom_css": ":root{--primary:red}"}); st != 200 {
		t.Fatalf("set CSS: %d", st)
	}
	seen := map[string]bool{}
	for _, u := range []string{"/realms/lab/login", "/realms/lab/login", "/realms/beta/login"} {
		resp := must(http.Get(e.ts.URL + u))
		page := body(t, resp)
		csp := resp.Header.Get("Content-Security-Policy")
		if strings.Contains(csp, "unsafe-") || strings.Contains(csp, "script-src *") {
			t.Fatalf("%s: CSP %q", u, csp)
		}
		m := regexp.MustCompile(`style-src 'self' 'nonce-([^']+)'`).FindStringSubmatch(csp)
		if s := regexp.MustCompile(`script-src 'self' 'nonce-([^']+)'`).FindStringSubmatch(csp); s == nil || m == nil || s[1] != m[1] {
			t.Fatalf("%s: script nonce missing or different from the style nonce in %q", u, csp)
		}
		if m == nil {
			t.Fatalf("%s: no style nonce in %q", u, csp)
		}
		if seen[m[1]] {
			t.Errorf("%s: nonce %q reused", u, m[1])
		}
		seen[m[1]] = true
		styles := regexp.MustCompile(`<style\b[^>]*>`).FindAllString(page, -1)
		if want := strings.Contains(u, "lab"); (len(styles) == 1) != want {
			t.Errorf("%s: style tags %q", u, styles)
		}
		for _, tag := range styles {
			if !strings.Contains(tag, `nonce="`+m[1]+`"`) {
				t.Errorf("%s: %s lacks the response nonce", u, tag)
			}
		}
	}
}
