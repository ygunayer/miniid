package server

// These tests come from a security review. Each "Fixed" comment describes
// an issue as it was found (in the present tense of the code at the time)
// and the test now guards the fix; "Held up" tests cover attacks that
// already failed during the review.

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// noFollow returns a cookie-jar client that never follows redirects.
func (e *env) noFollow() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// loginCSRFToken loads the realm login page with c and returns the form token.
func (e *env) loginCSRFToken(c *http.Client, realm string) string {
	e.t.Helper()
	resp, err := c.Get(e.ts.URL + "/realms/" + realm + "/login")
	if err != nil {
		e.t.Fatal(err)
	}
	m := csrfRe.FindStringSubmatch(body(e.t, resp))
	if m == nil {
		e.t.Fatal("no csrf on login page")
	}
	return m[1]
}

func (e *env) postLogin(c *http.Client, realm, csrf, user, pw string) int {
	e.t.Helper()
	resp, err := c.PostForm(e.ts.URL+"/realms/"+realm+"/login", url.Values{"csrf": {csrf}, "username": {user}, "password": {pw}})
	if err != nil {
		e.t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// ---------------------------------------------------------------------------
// Fixed: with TrustProxy, the per-IP limiter trusts the LEFTMOST
// X-Forwarded-For entry, which the client controls (proxies append the real
// address on the right). A client whose real IP is already blocked keeps
// guessing by sending a fresh X-Forwarded-For value per request.
func TestWebSecurity_XFFSpoofBypassesIPRateLimit(t *testing.T) {
	e := setup(t)
	pu, _ := url.Parse(e.ts.URL)
	srv, err := New(e.st, Config{PublicURL: pu, TrustProxy: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	const realClient = "203.0.113.7"
	// The attacker's real IP has used up its failures.
	for i := 0; i < maxFailsPerIP; i++ {
		srv.limiter.fail("ip:" + realClient)
	}
	attempt := func(xff string) int {
		form := url.Values{"csrf": {"tok-0123456789abcdef0123456789abcdef"}, "username": {"nobody-" + xff}, "password": {"guess"}}
		req := httptest.NewRequest("POST", "/realms/lab/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: srv.csrfCookie(), Value: "tok-0123456789abcdef0123456789abcdef"})
		req.RemoteAddr = "127.0.0.1:40000" // the reverse proxy
		// What nginx ($proxy_add_x_forwarded_for), Caddy and Traefik send:
		// client-supplied value(s), then the real client address.
		req.Header.Set("X-Forwarded-For", xff+", "+realClient)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := srv.clientIP(func() *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("X-Forwarded-For", "6.6.6.6, "+realClient)
		return r
	}()); got != realClient {
		t.Errorf("clientIP picked attacker-supplied %q instead of proxy-appended %q", got, realClient)
	}
	if code := attempt("198.51.100.1"); code != http.StatusTooManyRequests {
		t.Errorf("blocked client evaded the per-IP limit with a spoofed X-Forwarded-For: status %d (want 429)", code)
	}
}

// Fixed: the limiter checks "blocked" before the (slow) Argon2 verification
// and records the failure only afterwards, so concurrent requests all pass
// the check. An account with one attempt left gets many guesses in parallel.
// (The same gap leaves concurrent Argon2 work, 64 MiB each, unbounded.)
func TestWebSecurity_LoginRateLimitRace(t *testing.T) {
	e := setup(t)
	c := e.noFollow()
	csrf := e.loginCSRFToken(c, "lab")
	for i := 0; i < maxFailsPerUser-1; i++ {
		if code := e.postLogin(c, "lab", csrf, "alice", "wrong-"+strconv.Itoa(i)); code != 401 {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	// One attempt remains; fire several at once. Blocked attempts answer 401
	// like wrong passwords, so count the attempts that reached verification.
	const parallel = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	before := e.srv.passwordChecks.Load()
	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			e.postLogin(c, "lab", csrf, "alice", "parallel-"+strconv.Itoa(i))
		}(i)
	}
	close(start)
	wg.Wait()
	if evaluated := e.srv.passwordChecks.Load() - before; evaluated > 1 {
		t.Errorf("%d passwords were checked against alice with only 1 attempt left (limit %d per window)", evaluated, maxFailsPerUser)
	}
}

// Fixed: the account page verifies the current password with no rate limit,
// so anyone holding a session cookie (stolen, shared computer, XSS in an RP
// on the same site...) can brute-force the user's password there, bypassing
// the 10-per-15-minutes login limit, and then take over the account
// permanently by changing it.
func TestWebSecurity_AccountPasswordCurrentPasswordBruteforce(t *testing.T) {
	e := setup(t)
	c := e.browser()
	resp, _ := c.Get(e.ts.URL + "/realms/lab/account")
	resp = e.login(c, resp, "lab", "alice", alicePW)
	page := body(t, resp)
	m := csrfRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("account page: %d", resp.StatusCode)
	}
	csrf := m[1]
	nc := &http.Client{Jar: c.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for i := 0; i < maxFailsPerUser+2; i++ {
		resp, _ := nc.PostForm(e.ts.URL+"/realms/lab/account/password", url.Values{"csrf": {csrf}, "current": {"guess-" + strconv.Itoa(i)},
			"new": {"attacker-password"}, "confirm": {"attacker-password"}})
		body(t, resp)
	}
	resp, _ = nc.PostForm(e.ts.URL+"/realms/lab/account/password", url.Values{"csrf": {csrf}, "current": {alicePW},
		"new": {"attacker-password"}, "confirm": {"attacker-password"}})
	body(t, resp)
	if resp.StatusCode == http.StatusSeeOther {
		t.Errorf("after %d wrong current passwords the correct guess still changed the password (no rate limit on /account/password)", maxFailsPerUser+2)
	}
}

// Fixed (enumeration): the lockout is keyed per account as well as per typed
// identifier, and a locked account answers 429 instead of 401. Lock a known
// username, then probe email addresses: the first attempt with an address
// that is that user's verified email is already 429. This links emails to
// accounts and confirms they exist, without knowing any password.
func TestWebSecurity_LockoutLeaksEmailToAccountMapping(t *testing.T) {
	e := setup(t)
	c := e.noFollow()
	csrf := e.loginCSRFToken(c, "lab")
	for i := 0; i < maxFailsPerUser; i++ {
		e.postLogin(c, "lab", csrf, "alice", "wrong-"+strconv.Itoa(i))
	}
	other := e.noFollow()
	ocsrf := e.loginCSRFToken(other, "lab")
	known := e.postLogin(other, "lab", ocsrf, "alice@example.com", "x")
	unknown := e.postLogin(other, "lab", ocsrf, "ghost@example.com", "x")
	if known != unknown {
		t.Errorf("first attempt with alice's email -> %d, with an unknown email -> %d: the lockout reveals which email belongs to the locked account", known, unknown)
	}
}

// Held up: custom CSS cannot close its <style> element, and the logo URL
// must be http(s); both are checked in the store, whatever the caller.
func TestWebSecurity_CustomCSSBreakoutRejected(t *testing.T) {
	e := setup(t)
	for _, css := range []string{
		"</style><img src=x>", "</STYLE><b>x</b>", "</sTyLe\t><b>", "</style/><b>", "</style\n>", "a{}</style ",
	} {
		if st, obj, _ := e.mgmtDo("PATCH", "/api/realms/lab", testAPIKey, map[string]any{"custom_css": css}); st != 400 {
			t.Errorf("custom CSS %q accepted (%d %v)", css, st, obj)
		}
	}
	for _, logo := range []string{"javascript:alert(1)", "data:image/svg+xml,<svg onload=alert(1)>", "//evil.test/x.png", "/logo.png"} {
		if st, _, _ := e.mgmtDo("PATCH", "/api/realms/lab", testAPIKey, map[string]any{"logo_url": logo}); st != 400 {
			t.Errorf("logo URL %q accepted (%d)", logo, st)
		}
	}
	// Strings that are not end tags are fine and stay in the style element.
	if st, obj, _ := e.mgmtDo("PATCH", "/api/realms/lab", testAPIKey, map[string]any{"custom_css": "body{color:red}/* </ style> <b>x</b> */",
		"display_name": `"><svg onload=alert(1)>`, "logo_url": "https://example.com/logo.svg"}); st != 200 {
		t.Fatalf("branding update: %d %v", st, obj)
	}
	page := body(t, must(http.Get(e.ts.URL+"/realms/lab/login")))
	if strings.Contains(page, "<svg") || !strings.Contains(page, `src="https://example.com/logo.svg"`) {
		t.Errorf("display name not escaped or logo missing:\n%s", page)
	}
	if i := regexp.MustCompile(`<style nonce="[^"]+">`).FindStringIndex(page); i == nil || !strings.Contains(page[i[1]:], "<b>x</b> */</style>") {
		t.Errorf("custom CSS not kept inside <style>")
	}
}

func must(r *http.Response, err error) *http.Response {
	if err != nil {
		panic(err)
	}
	return r
}

// Held up: reflected parameters on the login and logout pages are escaped,
// and return_to only accepts same-origin paths (no tab/backslash tricks).
func TestWebSecurity_ReflectedParamsAndReturnTo(t *testing.T) {
	e := setup(t)
	payload := `"><script>alert(1)</script>`
	resp := must(http.Get(e.ts.URL + "/realms/lab/login?login_hint=" + url.QueryEscape(payload) + "&return_to=" + url.QueryEscape("/x"+payload)))
	page := body(t, resp)
	if strings.Contains(page, "<script>") {
		t.Error("login page reflects unescaped markup")
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self' 'nonce-") || !strings.Contains(csp, "frame-ancestors 'none'") || resp.Header.Get("X-Frame-Options") != "DENY" ||
		resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("login page headers: %v", resp.Header)
	}
	for _, rt := range []string{"//evil.test", "/\\evil.test", "\\/evil.test", "/\t/evil.test", "/\n/evil.test", "https://evil.test",
		"/%09/evil.test", "/a/..//evil.test", "/.//evil.test", "javascript:alert(1)", " /evil", "/\x00/evil.test"} {
		got, ok := safeReturnTo(rt)
		if !ok {
			continue
		}
		// Accepted values must stay on this origin after http.Redirect cleans them.
		rec := httptest.NewRecorder()
		http.Redirect(rec, httptest.NewRequest("GET", "/", nil), got, 303)
		loc, _ := url.Parse(rec.Header().Get("Location"))
		if loc == nil || loc.Host != "" || strings.HasPrefix(rec.Header().Get("Location"), "//") {
			t.Errorf("return_to %q redirects off-site: %q", rt, rec.Header().Get("Location"))
		}
	}
	// Logout confirmation page echoes arbitrary params escaped.
	c := e.browser()
	r := must(c.Get(e.ts.URL + "/realms/lab/account"))
	body(t, e.login(c, r, "lab", "alice", alicePW))
	page = body(t, must(c.Get(e.ts.URL+"/realms/lab/logout?"+url.QueryEscape(payload)+"="+url.QueryEscape(payload))))
	if strings.Contains(page, "<script>") {
		t.Error("logout page reflects unescaped markup")
	}
}

// Held up: sessions are realm-bound, fixation is prevented, disabled
// users lose their session, and cookies are HttpOnly + SameSite.
func TestWebSecurity_SessionHandling(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	c := e.noFollow()
	csrf := e.loginCSRFToken(c, "lab")
	// Plant a fixed session cookie before login.
	u, _ := url.Parse(e.ts.URL)
	c.Jar.SetCookies(u, []*http.Cookie{{Name: "miniid_session_lab", Value: "attacker-fixed", Path: "/"}})
	resp := must(c.PostForm(e.ts.URL+"/realms/lab/login", url.Values{"csrf": {csrf}, "username": {"alice"}, "password": {alicePW}}))
	body(t, resp)
	var sc *http.Cookie
	for _, k := range resp.Cookies() {
		if k.Name == "miniid_session_lab" {
			sc = k
		}
	}
	if sc == nil || sc.Value == "attacker-fixed" || !sc.HttpOnly || sc.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session cookie: %+v", sc)
	}
	// The lab session token does not work as a beta session.
	mc := e.noFollow()
	mc.Jar.SetCookies(u, []*http.Cookie{{Name: "miniid_session_beta", Value: sc.Value, Path: "/"}})
	if r := must(mc.Get(e.ts.URL + "/realms/beta/account")); r.StatusCode != http.StatusFound {
		t.Errorf("lab session accepted by beta realm: %d", r.StatusCode)
	}
	// Disabling alice kills the session.
	alice, _ := e.st.UserByUsername(ctx, e.realm.ID, "alice")
	alice.Disabled = true
	if err := e.st.UpdateUser(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if r := must(c.Get(e.ts.URL + "/realms/lab/account")); r.StatusCode != http.StatusFound {
		t.Errorf("disabled user's session still works: %d", r.StatusCode)
	}
	// The asset server does not escape its root or list directories.
	for _, p := range []string{"/assets/../assets.go", "/assets/%2e%2e/assets.go", "/assets/..%2fassets.go", "/assets/css/", "/assets/"} {
		req, _ := http.NewRequest("GET", e.ts.URL+p, nil)
		req.URL.RawPath, req.URL.Opaque = "", p
		r, err := http.DefaultClient.Do(req)
		if err == nil {
			b := body(t, r)
			if r.StatusCode == http.StatusOK || strings.Contains(b, "package assets") {
				t.Errorf("%s served %d: %.80q", p, r.StatusCode, b)
			}
		}
	}
}
