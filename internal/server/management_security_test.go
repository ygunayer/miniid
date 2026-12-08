package server

// These tests come from a security review. Each "Fixed" comment describes
// an issue as it was found (in the present tense of the code at the time)
// and the test now guards the fix; "Held up" tests cover attacks that
// already failed during the review.

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/selgesel/miniid/internal/store"
)

// Fixed: Realm TTLs have a lower bound but no upper bound, and the seconds->Duration
// conversion overflows silently. 18446744134 s wraps to ~60 s and is
// accepted; 9*10^9 s (~285 years) is accepted as an access-token lifetime,
// i.e. effectively non-expiring, non-revocable bearer tokens.
func TestManagementSecurity_RealmTTLOverflowAndNoUpperBound(t *testing.T) {
	e := setup(t)
	st, r, _ := e.mgmtDo("PATCH", "/api/realms/lab", testAPIKey, map[string]any{"access_token_ttl": int64(18446744134)})
	if st == 200 {
		t.Errorf("overflowing access_token_ttl 18446744134 accepted, stored as %v s", r["access_token_ttl"])
	}
	st, r, _ = e.mgmtDo("PATCH", "/api/realms/lab", testAPIKey, map[string]any{"access_token_ttl": int64(9e9)})
	if st == 200 {
		t.Errorf("access_token_ttl of %v s (~285 years) accepted", r["access_token_ttl"])
	}
}

// Fixed: Usernames may contain invisible / format characters (only ASCII
// whitespace is rejected), so a second user "alice​" renders
// identically to "alice" in `miniid user list`.
func TestManagementSecurity_InvisibleCharsInUsername(t *testing.T) {
	e := setup(t)
	for _, name := range []string{"alice​", "alice ", "al\u0000ice", "alice‮"} {
		st, _, _ := e.mgmtDo("POST", "/api/realms/lab/users", testAPIKey,
			map[string]any{"username": name, "password": "long-enough-pw"})
		if st == 201 {
			t.Errorf("username %q accepted (indistinguishable from an existing one when displayed)", name)
		}
	}
}

// ---- held up during the review ----

// Held up: Every route requires the API key, including unknown paths; only
// /healthz is open.
func TestManagementSecurity_AllRoutesRequireAuth(t *testing.T) {
	e := setup(t)
	routes := [][2]string{{"GET", "/api/health"}, {"GET", "/api/realms"}, {"POST", "/api/realms"},
		{"POST", "/api/realms/lab/rotate-key"}, {"PATCH", "/api/realms/lab/clients/homelab-oidc"},
		{"POST", "/api/realms/lab/users/alice/logout"}, {"GET", "/healthz/x"},
		{"GET", "/api/realms/beta"}, {"PATCH", "/api/realms/beta"}, {"DELETE", "/api/realms/lab"},
		{"GET", "/api/realms/lab/clients"}, {"POST", "/api/realms/lab/clients"},
		{"GET", "/api/realms/lab/clients/homelab-oidc"}, {"DELETE", "/api/realms/lab/clients/homelab-oidc"},
		{"POST", "/api/realms/lab/clients/homelab-oidc/secret"}, {"GET", "/api/realms/lab/users"},
		{"POST", "/api/realms/lab/users"}, {"GET", "/api/realms/lab/users/alice"},
		{"PATCH", "/api/realms/lab/users/alice"}, {"DELETE", "/api/realms/lab/users/alice"},
		{"PUT", "/api/realms/lab/users/alice/password"}, {"GET", "/nope"}, {"GET", "//api/realms"}}
	for _, h := range []string{"", "Basic " + testAPIKey, "Bearer", "Bearer  ", "bearer" + testAPIKey,
		"Bearer " + strings.ToUpper(testAPIKey), "Bearer " + testAPIKey[:len(testAPIKey)-1]} {
		for _, rt := range routes {
			req, _ := http.NewRequest(rt[0], e.mgmt.URL+rt[1], strings.NewReader(`{}`))
			if h != "" {
				req.Header.Set("Authorization", h)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 401 {
				t.Errorf("%s %s with %q: %d", rt[0], rt[1], h, resp.StatusCode)
			}
		}
	}
	// A browser cannot send a "simple" (no-preflight) request that passes.
	req, _ := http.NewRequest("POST", e.mgmt.URL+"/api/realms", strings.NewReader(`{"name":"csrf"}`))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Origin", "http://evil.test")
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 || resp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("cross-site simple request: %d, ACAO %q", resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"))
	}
}

// Held up: Mass assignment: sub, issuer, password hash and unknown fields
// such as is_master cannot be set.
func TestManagementSecurity_MassAssignment(t *testing.T) {
	e := setup(t)
	k := testAPIKey
	if st, r, _ := e.mgmtDo("POST", "/api/realms", k, map[string]any{"name": "evil", "is_master": true}); st != 400 {
		t.Errorf("create realm with is_master: %d %v", st, r)
	}
	if st, r, _ := e.mgmtDo("POST", "/api/realms", k, map[string]any{"name": "evil", "issuer": "https://x"}); st != 201 || r["issuer"] == "https://x" {
		t.Errorf("create realm with issuer: %d %v", st, r)
	}
	st, u, _ := e.mgmtDo("POST", "/api/realms/lab/users", k, map[string]any{"username": "m", "password": "long-enough-pw", "sub": "fixed-sub"})
	if st != 201 || u["sub"] == "fixed-sub" {
		t.Fatalf("sub assignable: %d %v", st, u)
	}
	for _, body := range []map[string]any{{"sub": "x"}, {"password": "long-enough-pw"}, {"password_hash": "x"}, {"realm_id": 1}} {
		if st, _, _ := e.mgmtDo("PATCH", "/api/realms/lab/users/alice", k, body); st != 400 {
			t.Errorf("PATCH %v: %d", body, st)
		}
	}
	if st, _, _ := e.mgmtDo("PATCH", "/api/realms/lab/users/alice", k, map[string]any{"is_master": true}); st != 400 {
		t.Errorf("is_master: %d", st)
	}
}

// Held up: Path values with escaped slashes, dots and SQL metacharacters are taken
// literally and cannot reach another realm's objects.
func TestManagementSecurity_PathSegments(t *testing.T) {
	e := setup(t)
	for _, p := range []string{"/api/realms/lab%2Fusers%2Falice", "/api/realms/beta/users/..%2F..%2Flab%2Fusers%2Falice",
		"/api/realms/beta/users/alice", "/api/realms/beta/users/alice'%20OR%20'1'='1", "/api/realms/LAB/users/alice",
		"/api/realms/beta/clients/" + url.PathEscape("homelab-oidc")} {
		if st, _, _ := e.mgmtDo("GET", p, testAPIKey, nil); st != 404 {
			t.Errorf("GET %s: %d", p, st)
		}
	}
	// Request bodies are capped at 1 MiB.
	big := strings.Repeat("a", 2<<20)
	if st, _, _ := e.mgmtDo("PUT", "/api/realms/lab/users/alice/password", testAPIKey, map[string]any{"password": big}); st != 400 {
		t.Errorf("2 MiB body: %d", st)
	}
	_ = time.Second
	_ = store.ErrNotFound
}
