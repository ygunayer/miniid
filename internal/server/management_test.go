package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func (e *env) mgmtDo(method, path, key string, in any) (int, map[string]any, []any) {
	e.t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.mgmt.URL+path, body)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var obj map[string]any
	var arr []any
	if json.Unmarshal(raw, &obj) != nil {
		json.Unmarshal(raw, &arr)
	}
	return resp.StatusCode, obj, arr
}

func TestManagementAPIAuth(t *testing.T) {
	e := setup(t)
	for _, key := range []string{"", "wrong-key-wrong-key-wrong-key", testAPIKey + "x"} {
		if st, _, _ := e.mgmtDo("GET", "/api/realms", key, nil); st != 401 {
			t.Errorf("key %q: status %d", key, st)
		}
	}
	if st, _, arr := e.mgmtDo("GET", "/api/realms", testAPIKey, nil); st != 200 || len(arr) != 2 {
		t.Fatalf("list realms: %d %v", st, arr)
	}
	// An empty configured key never authenticates anyone.
	e2 := setup(t)
	srv := httptestServer(t, e2, "")
	req, _ := http.NewRequest("GET", srv+"/api/realms", nil)
	req.Header.Set("Authorization", "Bearer ")
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 401 {
		t.Fatalf("empty key: %d", resp.StatusCode)
	}
}

func httptestServer(t *testing.T, e *env, key string) string {
	pu, _ := url.Parse(e.ts.URL)
	srv, err := New(e.st, Config{PublicURL: pu}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ts := newTestServer(t, srv.ManagementHandler(key))
	return ts
}

func TestManagementAPICRUD(t *testing.T) {
	e := setup(t)
	k := testAPIKey

	st, r, _ := e.mgmtDo("POST", "/api/realms", k, map[string]any{"name": "home", "display_name": "Home"})
	if st != 201 || r["issuer"] != e.ts.URL+"/realms/home" {
		t.Fatalf("create realm: %d %v", st, r)
	}
	if st, _, _ := e.mgmtDo("POST", "/api/realms", k, map[string]any{"name": "home"}); st != 409 {
		t.Fatalf("duplicate realm: %d", st)
	}
	if st, _, _ := e.mgmtDo("POST", "/api/realms", k, map[string]any{"name": "Bad Name"}); st != 400 {
		t.Fatalf("invalid realm name: %d", st)
	}
	if st, _, _ := e.mgmtDo("POST", "/api/realms", k, map[string]any{"name": "x", "bogus": 1}); st != 400 {
		t.Fatalf("unknown field accepted: %d", st)
	}

	// Clients need a display name, and it cannot be cleared.
	if st, obj, _ := e.mgmtDo("POST", "/api/realms/home/clients", k, map[string]any{"client_id": "noname",
		"redirect_uris": []string{"https://homelab.test/cb"}}); st != 400 || obj["error"] != "name is required" {
		t.Fatalf("client without a name: %d %v", st, obj)
	}
	// Confidential OIDC client: secret returned once.
	st, c, _ := e.mgmtDo("POST", "/api/realms/home/clients", k, map[string]any{"name": "Home Lab OIDC", "client_id": "homelab-oidc",
		"redirect_uris": []string{"https://homelab.test/cb"}})
	if st != 201 || c["secret"] == nil || c["secret"] == "" {
		t.Fatalf("create client: %d %v", st, c)
	}
	if _, c2, _ := e.mgmtDo("GET", "/api/realms/home/clients/homelab-oidc", k, nil); c2["secret"] != nil {
		t.Fatal("secret returned on GET")
	}
	if st, _, _ := e.mgmtDo("PATCH", "/api/realms/home/clients/homelab-oidc", k, map[string]any{"name": " "}); st != 400 {
		t.Fatalf("name cleared: %d", st)
	}
	// SAML client whose ID is a URL: must work as a path segment.
	entity := "https://wiki.test/saml/metadata"
	st, _, _ = e.mgmtDo("POST", "/api/realms/home/clients", k, map[string]any{"name": "Wiki", "client_id": entity, "protocol": "saml",
		"redirect_uris": []string{"https://wiki.test/saml/acs"}})
	if st != 201 {
		t.Fatalf("create SAML client: %d", st)
	}
	if st, got, _ := e.mgmtDo("GET", "/api/realms/home/clients/"+url.PathEscape(entity), k, nil); st != 200 || got["client_id"] != entity {
		t.Fatalf("get SAML client by URL id: %d %v", st, got)
	}
	st, rot, _ := e.mgmtDo("POST", "/api/realms/home/clients/homelab-oidc/secret", k, nil)
	if st != 200 || rot["secret"] == c["secret"] {
		t.Fatalf("rotate secret: %d", st)
	}

	// Users.
	if st, _, _ := e.mgmtDo("POST", "/api/realms/home/users", k, map[string]any{"username": "bob", "password": "short"}); st != 400 {
		t.Fatalf("short password: %d", st)
	}
	if st, u, _ := e.mgmtDo("POST", "/api/realms/home/users", k, map[string]any{"username": "boss", "password": "long-enough", "is_admin": true}); st != 201 || u["is_admin"] != true {
		t.Fatalf("create admin: %d %v", st, u)
	}
	if st, u, _ := e.mgmtDo("PATCH", "/api/realms/home/users/boss", k, map[string]any{"is_admin": false}); st != 200 || u["is_admin"] != false {
		t.Fatalf("remove admin: %d %v", st, u)
	}
	st, u, _ := e.mgmtDo("POST", "/api/realms/home/users", k, map[string]any{"username": "bob", "password": "long-enough",
		"email": "bob@example.com", "groups": []string{"family"}})
	if st != 201 || u["password"] != nil || u["sub"] == "" {
		t.Fatalf("create user: %d %v", st, u)
	}
	st, u, _ = e.mgmtDo("PATCH", "/api/realms/home/users/bob", k, map[string]any{"groups": []string{"family", "music"}})
	if st != 200 || len(u["groups"].([]any)) != 2 || u["email"] != "bob@example.com" {
		t.Fatalf("patch user: %d %v", st, u)
	}
	if st, _, _ := e.mgmtDo("PUT", "/api/realms/home/users/bob/password", k, map[string]any{"password": "a-new-password"}); st != 204 {
		t.Fatalf("set password: %d", st)
	}
	home, _ := e.st.RealmByName(context.Background(), "home")
	bob, _ := e.st.UserByUsername(context.Background(), home.ID, "bob")
	if !bob.CheckPassword("a-new-password") {
		t.Fatal("password not changed")
	}
	if st, _, _ := e.mgmtDo("DELETE", "/api/realms/home/users/bob", k, nil); st != 204 {
		t.Fatalf("delete user: %d", st)
	}
	if st, _, _ := e.mgmtDo("GET", "/api/realms/home/users/bob", k, nil); st != 404 {
		t.Fatalf("deleted user still there: %d", st)
	}

	if st, _, _ := e.mgmtDo("DELETE", "/api/realms/home", k, nil); st != 204 {
		t.Fatalf("delete realm: %d", st)
	}
}

func newTestServer(t *testing.T, h http.Handler) string {
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts.URL
}

// The management port answers /healthz without the API key; the public port
// has no health check.
func TestManagementHealthz(t *testing.T) {
	e := setup(t)
	resp := must(http.Get(e.mgmt.URL + "/healthz"))
	if b := body(t, resp); resp.StatusCode != 200 || !strings.Contains(b, `"ok"`) {
		t.Fatalf("healthz: %d %s", resp.StatusCode, b)
	}
	if resp := must(http.Get(e.ts.URL + "/healthz")); resp.StatusCode != 404 {
		t.Errorf("public /healthz: %d", resp.StatusCode)
	}
	for _, p := range []string{"/admin/", "/"} {
		if resp := must(http.Get(e.ts.URL + p)); resp.StatusCode != 404 {
			t.Errorf("public %s: %d", p, resp.StatusCode)
		}
	}
}

// Key rotation, client updates, user sign-out and branding through the API.
func TestManagementAPIOperations(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	keys, _ := e.st.SigningKeys(ctx, e.realm.ID)
	if st, _, _ := e.mgmtDo("POST", "/api/realms/lab/rotate-key", testAPIKey, nil); st != 204 {
		t.Fatalf("rotate key: %d", st)
	}
	if after, _ := e.st.SigningKeys(ctx, e.realm.ID); len(after) != len(keys)+1 {
		t.Errorf("keys: %d before, %d after", len(keys), len(after))
	}

	st, obj, _ := e.mgmtDo("PATCH", "/api/realms/lab/clients/homelab-oidc", testAPIKey, map[string]any{"name": "Home Lab OIDC",
		"redirect_uris": []string{"https://homelab.test/new-callback"}})
	if st != 200 || obj["name"] != "Home Lab OIDC" {
		t.Fatalf("update client: %d %v", st, obj)
	}
	if c, _ := e.st.ClientByClientID(ctx, e.realm.ID, "homelab-oidc"); !c.HasRedirectURI("https://homelab.test/new-callback") || c.Public() {
		t.Errorf("client after update: %+v", c)
	}
	if st, _, _ := e.mgmtDo("PATCH", "/api/realms/lab/clients/homelab-oidc", testAPIKey, map[string]any{"redirect_uris": []string{"javascript:alert(1)"}}); st != 400 {
		t.Errorf("bad redirect URI accepted: %d", st)
	}
	if st, _, _ := e.mgmtDo("PATCH", "/api/realms/lab/clients/homelab-oidc", testAPIKey, map[string]any{"saml_nameid": "email"}); st != 400 {
		t.Errorf("SAML setting on an OIDC client accepted: %d", st)
	}

	c := e.browser()
	resp, _ := c.Get(e.ts.URL + "/realms/lab/account")
	resp = e.login(c, resp, "lab", "alice", alicePW)
	body(t, resp)
	if resp.Request.URL.Path != "/realms/lab/account" {
		t.Fatalf("alice login landed on %s", resp.Request.URL)
	}
	if st, _, _ := e.mgmtDo("POST", "/api/realms/lab/users/alice/logout", testAPIKey, nil); st != 204 {
		t.Fatalf("logout user: %d", st)
	}
	nc := e.noFollow()
	nc.Jar = c.Jar
	if r := must(nc.Get(e.ts.URL + "/realms/lab/account")); r.StatusCode != http.StatusFound {
		t.Errorf("session survived user logout: %d", r.StatusCode)
	}

	st, obj, _ = e.mgmtDo("PATCH", "/api/realms/lab", testAPIKey, map[string]any{"logo_url": "https://example.com/l.png", "custom_css": ":root{}"})
	if st != 200 || obj["logo_url"] != "https://example.com/l.png" || obj["custom_css"] != ":root{}" {
		t.Fatalf("branding: %d %v", st, obj)
	}
	if st, obj, _ = e.mgmtDo("PATCH", "/api/realms/lab", testAPIKey, map[string]any{"logo_url": "", "custom_css": ""}); st != 200 || obj["logo_url"] != "" {
		t.Fatalf("clear branding: %d %v", st, obj)
	}
}
