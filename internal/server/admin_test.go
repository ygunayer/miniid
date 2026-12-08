package server

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/selgesel/miniid/internal/store"
)

const bossPW = "boss password 123"

// adminEnv adds an administrator "boss" to the lab realm and signs them in.
type adminEnv struct {
	*env
	c    *http.Client
	csrf string
}

func setupAdmin(t *testing.T) *adminEnv {
	e := setup(t)
	boss := &store.User{RealmID: e.realm.ID, Username: "boss", Email: "boss@example.com", EmailVerified: true, IsAdmin: true}
	if err := e.st.CreateUser(context.Background(), boss, bossPW); err != nil {
		t.Fatal(err)
	}
	a := &adminEnv{env: e, c: e.browser()}
	resp := must(a.c.Get(e.ts.URL + "/realms/lab/admin/users"))
	resp = e.login(a.c, resp, "lab", "boss", bossPW)
	page := body(t, resp)
	if resp.StatusCode != 200 || !strings.Contains(page, "alice") {
		t.Fatalf("admin user list after login: %d %s", resp.StatusCode, page)
	}
	a.csrf = csrfRe.FindStringSubmatch(page)[1]
	return a
}

func (a *adminEnv) get(path string) (int, string) {
	a.t.Helper()
	resp := must(a.c.Get(a.ts.URL + path))
	return resp.StatusCode, body(a.t, resp)
}

// post submits a form with the session's CSRF token. It does not follow
// the redirect, so the status says what happened.
func (a *adminEnv) post(path string, form url.Values) (int, string, string) {
	a.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	if form.Get("csrf") == "" {
		form.Set("csrf", a.csrf)
	}
	c := *a.c
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp := must(c.PostForm(a.ts.URL+path, form))
	return resp.StatusCode, resp.Header.Get("Location"), body(a.t, resp)
}

func (a *adminEnv) user(name string) *store.User {
	u, err := a.st.UserByUsername(context.Background(), a.realm.ID, name)
	if err != nil {
		return nil
	}
	return u
}

func TestAdminAccess(t *testing.T) {
	e := setup(t)
	// Signed out: to the login page, coming back afterwards.
	resp := must(noFollow().Get(e.ts.URL + "/realms/lab/admin/users"))
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || !strings.Contains(loc, "/realms/lab/login") ||
		!strings.Contains(loc, url.QueryEscape("/realms/lab/admin/users")) {
		t.Fatalf("signed out: %d %s", resp.StatusCode, loc)
	}
	// The query survives, so "New client" opens the form after signing in.
	resp = must(noFollow().Get(e.ts.URL + "/realms/lab/admin/clients?new"))
	if loc := resp.Header.Get("Location"); !strings.Contains(loc, url.QueryEscape("/realms/lab/admin/clients?new")) {
		t.Fatalf("signed out, ?new: %s", loc)
	}
	// A user without the admin flag is refused.
	c := e.browser()
	resp = e.login(c, must(c.Get(e.ts.URL+"/realms/lab/admin/users")), "lab", "alice", alicePW)
	if page := body(t, resp); resp.StatusCode != http.StatusForbidden || !strings.Contains(page, "not an administrator") {
		t.Fatalf("non-admin: %d %s", resp.StatusCode, page)
	}
	// Nor does their account page offer it.
	if page := body(t, must(c.Get(e.ts.URL+"/realms/lab/account"))); strings.Contains(page, "/admin") {
		t.Error("account page links to admin for a non-admin")
	}
	if resp := must(c.PostForm(e.ts.URL+"/realms/lab/admin/users", url.Values{"username": {"x"}, "password": {"long-enough-pw"}})); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin POST: %d", resp.StatusCode)
	}
	if e.st != nil {
		if _, err := e.st.UserByUsername(context.Background(), e.realm.ID, "x"); err == nil {
			t.Fatal("non-admin created a user")
		}
	}
}

func TestAdminRealmScope(t *testing.T) {
	a := setupAdmin(t)
	// The lab admin has no session in beta: the beta admin pages ask for a
	// beta sign-in.
	resp := must(noFollow().Get(a.ts.URL + "/realms/beta/admin/users"))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("other realm without session: %d", resp.StatusCode)
	}
	c := *a.c
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp = must(c.Get(a.ts.URL + "/realms/beta/admin/users"))
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "/realms/beta/login") {
		t.Fatalf("lab admin on beta admin: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// The lab session cookie replayed under the beta name is not a beta session.
	u, _ := url.Parse(a.ts.URL)
	var labSession string
	for _, ck := range a.c.Jar.Cookies(u) {
		if ck.Name == "miniid_session_lab" {
			labSession = ck.Value
		}
	}
	req, _ := http.NewRequest("GET", a.ts.URL+"/realms/beta/admin/users", nil)
	req.AddCookie(&http.Cookie{Name: "miniid_session_beta", Value: labSession})
	if resp := must(noFollow().Do(req)); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("lab session accepted by beta admin: %d", resp.StatusCode)
	}
	// Users of other realms are not reachable by name from lab's pages.
	betaUser := &store.User{RealmID: a.other.ID, Username: "carol"}
	if err := a.st.CreateUser(context.Background(), betaUser, "carol password"); err != nil {
		t.Fatal(err)
	}
	if st, _ := a.get("/realms/lab/admin/users/carol"); st != http.StatusNotFound {
		t.Fatalf("beta user via lab admin: %d", st)
	}
	if st, _, _ := a.post("/realms/lab/admin/users/carol/delete", nil); st != http.StatusNotFound {
		t.Fatalf("delete beta user via lab admin: %d", st)
	}
}

func TestAdminCSRFAndReauth(t *testing.T) {
	a := setupAdmin(t)
	if st, _, page := a.post("/realms/lab/admin/users", url.Values{"csrf": {"wrong"}, "username": {"x"}, "password": {"long-enough-pw"}}); st != http.StatusForbidden || !strings.Contains(page, "expired") {
		t.Fatalf("bad CSRF: %d", st)
	}
	if a.user("x") != nil {
		t.Fatal("user created without a valid CSRF token")
	}
	// An old sign-in must be renewed.
	old := adminReauth
	adminReauth = time.Nanosecond
	defer func() { adminReauth = old }()
	c := *a.c
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp := must(c.Get(a.ts.URL + "/realms/lab/admin/settings"))
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "/realms/lab/login") {
		t.Fatalf("stale sign-in: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if st, loc, _ := a.post("/realms/lab/admin/settings/rotate-key", nil); st != http.StatusSeeOther || !strings.Contains(loc, "/login") {
		t.Fatalf("stale sign-in POST: %d %s", st, loc)
	}
}

func TestAdminUsers(t *testing.T) {
	a := setupAdmin(t)
	if st, page := a.get("/realms/lab/admin/users?new"); st != 200 || !strings.Contains(page, `name="password"`) {
		t.Fatalf("new user form: %d", st)
	}
	// Refused input keeps what was typed.
	st, _, page := a.post("/realms/lab/admin/users", url.Values{"username": {"dave"}, "email": {"not-an-email"}, "password": {"long-enough-pw"}})
	if st != http.StatusBadRequest || !strings.Contains(page, "Email address is not valid") || !strings.Contains(page, `value="dave"`) {
		t.Fatalf("invalid user: %d %s", st, page)
	}
	if st, _, page := a.post("/realms/lab/admin/users", url.Values{"username": {"alice"}, "password": {"long-enough-pw"}}); st != http.StatusBadRequest || !strings.Contains(page, "already exists") {
		t.Fatalf("duplicate user: %d", st)
	}
	st, loc, _ := a.post("/realms/lab/admin/users", url.Values{"username": {"dave"}, "email": {"dave@example.com"},
		"email_verified": {"1"}, "first_name": {"Dave"}, "groups": {"music, family"}, "password": {"dave password"}})
	if st != http.StatusSeeOther || loc != "/realms/lab/admin/users/dave?done=user-created" {
		t.Fatalf("create user: %d %s", st, loc)
	}
	d := a.user("dave")
	if d == nil || !d.EmailVerified || d.FirstName != "Dave" || strings.Join(d.Groups, ",") != "music,family" || d.IsAdmin || !d.CheckPassword("dave password") {
		t.Fatalf("created user: %+v", d)
	}
	if _, page := a.get(loc); !strings.Contains(page, "User created.") {
		t.Error("no notice after creating")
	}
	// Edit: make an admin, then disable.
	if st, _, _ := a.post("/realms/lab/admin/users/dave", url.Values{"username": {"dave"}, "email": {"dave@example.com"}, "is_admin": {"1"}, "disabled": {"1"}}); st != http.StatusSeeOther {
		t.Fatalf("update user: %d", st)
	}
	if d = a.user("dave"); !d.IsAdmin || !d.Disabled || d.EmailVerified {
		t.Fatalf("updated user: %+v", d)
	}
	if st, _, _ := a.post("/realms/lab/admin/users/dave/password", url.Values{"password": {"short"}}); st != http.StatusBadRequest {
		t.Fatalf("short password: %d", st)
	}
	if st, _, _ := a.post("/realms/lab/admin/users/dave/password", url.Values{"password": {"a new password"}}); st != http.StatusSeeOther || !a.user("dave").CheckPassword("a new password") {
		t.Fatalf("set password: %d", st)
	}
	if st, _, _ := a.post("/realms/lab/admin/users/dave/logout", nil); st != http.StatusSeeOther {
		t.Fatalf("sign out user: %d", st)
	}
	if st, loc, _ := a.post("/realms/lab/admin/users/dave/delete", nil); st != http.StatusSeeOther || !strings.HasSuffix(loc, "/users?done=user-deleted") || a.user("dave") != nil {
		t.Fatalf("delete user: %d %s", st, loc)
	}
	// Names are escaped in the pages.
	a.post("/realms/lab/admin/users", url.Values{"username": {"<b>x</b>"}, "password": {"long-enough-pw"}})
	if _, page := a.get("/realms/lab/admin/users"); strings.Contains(page, "<b>x</b>") || !strings.Contains(page, html.EscapeString("<b>x</b>")) {
		t.Error("username not escaped in the user list")
	}
}

func TestAdminCannotLockThemselvesOut(t *testing.T) {
	a := setupAdmin(t)
	page := func() string { _, p := a.get("/realms/lab/admin/users/boss"); return p }()
	if !strings.Contains(page, "cannot remove your own administrator access") || strings.Contains(page, "Delete boss") {
		t.Fatal("own user page offers lockout actions")
	}
	// The boxes are left out of the form; even if sent unchecked, the flags stay.
	if st, _, _ := a.post("/realms/lab/admin/users/boss", url.Values{"username": {"boss"}, "email": {"boss@example.com"}, "email_verified": {"1"}}); st != http.StatusSeeOther {
		t.Fatalf("save own user: %d", st)
	}
	if b := a.user("boss"); !b.IsAdmin || b.Disabled {
		t.Fatalf("admin removed their own access: %+v", b)
	}
	if st, _, _ := a.post("/realms/lab/admin/users/boss", url.Values{"username": {"boss"}, "email": {"boss@example.com"}, "disabled": {"1"}}); st != http.StatusSeeOther || a.user("boss").Disabled {
		t.Fatal("admin disabled themselves")
	}
	if st, _, _ := a.post("/realms/lab/admin/users/boss/delete", nil); st != http.StatusBadRequest || a.user("boss") == nil {
		t.Fatalf("admin deleted themselves: %d", st)
	}
	// Email-only sign-in needs the admin's own verified address.
	a.post("/realms/lab/admin/users/boss", url.Values{"username": {"boss"}, "email": {"boss@example.com"}})
	st, _, p := a.post("/realms/lab/admin/settings", url.Values{"login_with": {"email"}, "access_token_ttl": {"300"}, "refresh_token_ttl": {"3600"}, "session_ttl": {"3600"}})
	if st != http.StatusBadRequest || !strings.Contains(p, "lock you out") {
		t.Fatalf("email-only without own verified email: %d", st)
	}
	// Changing your own password keeps you signed in.
	if st, _, _ := a.post("/realms/lab/admin/users/boss/password", url.Values{"password": {"another password"}}); st != http.StatusSeeOther {
		t.Fatalf("own password: %d", st)
	}
	if st, _ := a.get("/realms/lab/admin/users"); st != 200 {
		t.Fatalf("signed out after changing own password: %d", st)
	}
}

var secretRe = regexp.MustCompile(`select-all">([^<]+)</code>`)

func TestAdminClients(t *testing.T) {
	a := setupAdmin(t)
	if st, page := a.get("/realms/lab/admin/clients"); st != 200 || !strings.Contains(page, "homelab-oidc") {
		t.Fatalf("client list: %d", st)
	}
	if st, _, page := a.post("/realms/lab/admin/clients", url.Values{"protocol": {"oidc"}, "client_id": {"wiki"}, "name": {"Wiki"}}); st != http.StatusBadRequest || !strings.Contains(page, "at least one redirect URI") {
		t.Fatalf("client without redirect URI: %d", st)
	}
	st, _, page := a.post("/realms/lab/admin/clients", url.Values{"protocol": {"oidc"}, "client_id": {"wiki"}, "name": {"Wiki"},
		"redirect_uris": {"https://wiki.test/cb\r\n\r\nhttps://wiki.test/cb2\r\n"}})
	m := secretRe.FindStringSubmatch(page)
	if st != http.StatusCreated || m == nil {
		t.Fatalf("create confidential client: %d %s", st, page)
	}
	c, _ := a.st.ClientByClientID(context.Background(), a.realm.ID, "wiki")
	if c == nil || !c.CheckSecret(m[1]) || len(c.RedirectURIs) != 2 {
		t.Fatalf("created client: %+v", c)
	}
	// The secret is shown once: not on the client's page afterwards.
	if _, page := a.get("/realms/lab/admin/clients/wiki"); strings.Contains(page, m[1]) {
		t.Fatal("secret shown again")
	}
	if st, _, page := a.post("/realms/lab/admin/clients/wiki", url.Values{"name": {" "}, "redirect_uris": {"https://wiki.test/new"}}); st != http.StatusBadRequest || !strings.Contains(page, "display name is required") {
		t.Fatalf("update client without a name: %d", st)
	}
	if st, _, _ := a.post("/realms/lab/admin/clients/wiki", url.Values{"name": {"Team wiki"}, "redirect_uris": {"https://wiki.test/new"}}); st != http.StatusSeeOther {
		t.Fatalf("update client: %d", st)
	}
	c, _ = a.st.ClientByClientID(context.Background(), a.realm.ID, "wiki")
	if c.Name != "Team wiki" || !c.HasRedirectURI("https://wiki.test/new") || c.HasRedirectURI("https://wiki.test/cb") {
		t.Fatalf("updated client: %+v", c)
	}
	st, _, page = a.post("/realms/lab/admin/clients/wiki/secret", nil)
	if m2 := secretRe.FindStringSubmatch(page); st != 200 || m2 == nil || m2[1] == m[1] {
		t.Fatalf("rotate secret: %d", st)
	}
	// Public clients get no secret.
	st, loc, _ := a.post("/realms/lab/admin/clients", url.Values{"protocol": {"oidc"}, "client_id": {"spa2"}, "name": {"SPA"}, "public": {"1"}, "redirect_uris": {"https://spa.test/cb"}})
	if st != http.StatusSeeOther || !strings.Contains(loc, "/clients/spa2") {
		t.Fatalf("create public client: %d", st)
	}
	// A SAML client whose ID is a URL, reached through its escaped path.
	entity := "https://sp.test/saml/metadata"
	st, loc, page = a.post("/realms/lab/admin/clients", url.Values{"protocol": {"saml"}, "client_id": {entity}, "name": {"SP"},
		"redirect_uris": {"https://sp.test/saml/acs"}, "saml_nameid": {"username"}, "saml_attributes_username": {"1"}, "saml_attributes_groups": {"1"}})
	if st != http.StatusSeeOther || loc != "/realms/lab/admin/clients/"+url.PathEscape(entity)+"?done=client-saved" {
		t.Fatalf("create SAML client: %d %s %s", st, loc, page)
	}
	if st, page := a.get(loc); st != 200 || !strings.Contains(page, entity) {
		t.Fatalf("SAML client page: %d", st)
	}
	sc, _ := a.st.ClientByClientID(context.Background(), a.realm.ID, entity)
	if sc.SAMLNameID != "username" || strings.Join(sc.SAMLAttributes, ",") != "username,groups" {
		t.Fatalf("SAML client: %+v", sc)
	}
	if st, _, _ := a.post("/realms/lab/admin/clients", url.Values{"protocol": {"saml"}, "client_id": {"x"}, "name": {"X"}, "public": {"1"}, "redirect_uris": {"https://sp.test/acs"}}); st != http.StatusBadRequest {
		t.Fatalf("public SAML client: %d", st)
	}
	if st, _, _ := a.post("/realms/lab/admin/clients/wiki/delete", nil); st != http.StatusSeeOther {
		t.Fatalf("delete client: %d", st)
	}
	if _, err := a.st.ClientByClientID(context.Background(), a.realm.ID, "wiki"); err == nil {
		t.Fatal("client not deleted")
	}
}

func TestAdminSettings(t *testing.T) {
	a := setupAdmin(t)
	if st, page := a.get("/realms/lab/admin/settings"); st != 200 || !strings.Contains(page, `value="300"`) {
		t.Fatalf("settings page: %d", st)
	}
	form := url.Values{"display_name": {"The Lab"}, "login_with": {"email"}, "logo_url": {"https://example.com/l.png"},
		"custom_css": {".realm{color:red}\r\n"}, "access_token_ttl": {"600"}, "refresh_token_ttl": {"86400"}, "session_ttl": {"3600"}}
	if st, loc, _ := a.post("/realms/lab/admin/settings", form); st != http.StatusSeeOther || !strings.HasSuffix(loc, "done=settings-saved") {
		t.Fatalf("save settings: %d", st)
	}
	r, _ := a.st.RealmByName(context.Background(), "lab")
	if r.DisplayName != "The Lab" || r.LoginWith != "email" || r.CustomCSS != ".realm{color:red}\n" || r.AccessTokenTTL != 10*time.Minute || r.SessionTTL != time.Hour {
		t.Fatalf("saved realm: %+v", r)
	}
	// The store's checks apply: CSS that closes the style element, bad URLs, lifetimes.
	for k, v := range map[string]string{"custom_css": "</style><script>x</script>", "logo_url": "javascript:alert(1)", "access_token_ttl": "999999999", "session_ttl": "abc"} {
		f := url.Values{}
		for fk, fv := range form {
			f[fk] = fv
		}
		f.Set(k, v)
		if st, _, _ := a.post("/realms/lab/admin/settings", f); st != http.StatusBadRequest {
			t.Errorf("%s=%q: %d", k, v, st)
		}
	}
	// The admin pages do not apply the realm's custom CSS.
	if _, page := a.get("/realms/lab/admin/settings"); strings.Contains(page, "<style") {
		t.Error("custom CSS applied to the admin pages")
	}
	keys, _ := a.st.SigningKeys(context.Background(), a.realm.ID)
	if st, _, _ := a.post("/realms/lab/admin/settings/rotate-key", nil); st != http.StatusSeeOther {
		t.Fatalf("rotate key: %d", st)
	}
	if after, _ := a.st.SigningKeys(context.Background(), a.realm.ID); len(after) != len(keys)+1 {
		t.Fatalf("keys: %d -> %d", len(keys), len(after))
	}
}

func TestAdminPagesRender(t *testing.T) {
	a := setupAdmin(t)
	for _, p := range []string{"/users", "/users?new", "/users/alice", "/clients", "/clients?new", "/clients/homelab-oidc", "/settings"} {
		resp := must(a.c.Get(a.ts.URL + "/realms/lab/admin" + p))
		page := body(t, resp)
		if resp.StatusCode != 200 || !strings.Contains(page, "</html>") || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self' 'nonce-") {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	// The account page offers the admin pages to administrators.
	if _, page := a.get("/realms/lab/account"); !strings.Contains(page, "/realms/lab/admin/users") {
		t.Error("account page lacks the admin link")
	}
}

func TestSlug(t *testing.T) {
	for in, want := range map[string]string{
		"Home Lab OIDC":           "home-lab-oidc",
		"  --Grafana!! (prod) ":   "grafana-prod",
		"Café":                    "caf",
		"日本":                      "",
		strings.Repeat("ab ", 40): strings.TrimRight(strings.Repeat("ab-", 22)[:64], "-"),
	} {
		if got := slug(in); got != want {
			t.Errorf("slug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAdminClientForm(t *testing.T) {
	a := setupAdmin(t)
	// The page loads the admin script, which the CSP allows ('self').
	_, page := a.get("/realms/lab/admin/clients?new")
	m := regexp.MustCompile(`<script src="(/assets/js/admin\.js\?v=[0-9a-f]+)" defer>`).FindStringSubmatch(page)
	if m == nil || !strings.Contains(page, "data-client-form") || !strings.Contains(page, `data-protocol="saml"`) || !strings.Contains(page, "data-generate-client-id") || !strings.Contains(page, "Display name") {
		t.Fatalf("new client page lacks the script or protocol markers")
	}
	resp := must(http.Get(a.ts.URL + html.UnescapeString(m[1])))
	if js := body(t, resp); resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Type"), "javascript") || !strings.Contains(js, "clientForm") || !strings.Contains(js, "data-generate-client-id") {
		t.Fatalf("admin script: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	// The display name is required.
	if st, _, page := a.post("/realms/lab/admin/clients", url.Values{"protocol": {"oidc"}, "client_id": {"noname"}, "redirect_uris": {"https://x.test/cb"}}); st != http.StatusBadRequest || !strings.Contains(page, "display name is required") {
		t.Fatalf("client without a name: %d", st)
	}
	// An empty OIDC client ID is made from the name, or made up when the
	// name has no letters or digits.
	st, _, _ := a.post("/realms/lab/admin/clients", url.Values{"protocol": {"oidc"}, "name": {"Grafana (prod)"}, "redirect_uris": {"https://grafana.test/cb"}})
	if st != http.StatusCreated {
		t.Fatalf("client from name: %d", st)
	}
	if _, err := a.st.ClientByClientID(context.Background(), a.realm.ID, "grafana-prod"); err != nil {
		t.Fatal("client ID not made from the name")
	}
	st, loc, _ := a.post("/realms/lab/admin/clients", url.Values{"protocol": {"oidc"}, "name": {"???"}, "public": {"1"}, "redirect_uris": {"https://x.test/cb"}})
	if st != http.StatusSeeOther || !regexp.MustCompile(`/clients/client-[a-z0-9_-]{8}\?`).MatchString(loc) {
		t.Fatalf("client with a symbols-only name: %d %s", st, loc)
	}
	// SAML needs its entity ID, and takes no post-logout URIs.
	if st, _, page := a.post("/realms/lab/admin/clients", url.Values{"protocol": {"saml"}, "name": {"Wiki"}, "redirect_uris": {"https://sp.test/acs"}}); st != http.StatusBadRequest || !strings.Contains(page, "required") {
		t.Fatalf("SAML client without entity ID: %d", st)
	}
	if st, _, _ := a.post("/realms/lab/admin/clients", url.Values{"protocol": {"saml"}, "client_id": {"https://sp.test/md"}, "name": {"SP"}, "redirect_uris": {"https://sp.test/acs"},
		"post_logout_redirect_uris": {"https://sp.test/bye"}, "saml_attributes_email": {"1"}}); st != http.StatusSeeOther {
		t.Fatalf("SAML client: %d", st)
	}
	if c, _ := a.st.ClientByClientID(context.Background(), a.realm.ID, "https://sp.test/md"); c == nil || len(c.PostLogoutRedirectURIs) != 0 {
		t.Fatalf("SAML client kept post-logout URIs: %+v", c)
	}
	// Edit pages show only their protocol's fields.
	if _, page := a.get("/realms/lab/admin/clients/homelab-oidc"); strings.Contains(page, "saml_metadata") || !strings.Contains(page, "post_logout_redirect_uris") {
		t.Error("OIDC client page shows SAML fields or lacks OIDC ones")
	}
	if _, page := a.get("/realms/lab/admin/clients/" + url.PathEscape("https://sp.test/md")); !strings.Contains(page, "saml_metadata") || strings.Contains(page, "post_logout_redirect_uris") || !strings.Contains(page, "Entity ID") {
		t.Error("SAML client page shows OIDC fields or lacks SAML ones")
	}
}
