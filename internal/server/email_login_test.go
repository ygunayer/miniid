package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/selgesel/miniid/internal/store"
)

// tryLogin signs in on the lab realm's login page and reports whether it
// reached the app's callback with a code.
func (e *env) tryLogin(identifier, pw string) (ok bool, page string) {
	e.t.Helper()
	c := e.browser()
	resp, err := c.Get(e.authURL("homelab-oidc", nil))
	if err != nil {
		e.t.Fatal(err)
	}
	resp = e.login(c, resp, "lab", identifier, pw)
	if resp.StatusCode == http.StatusFound && strings.HasPrefix(resp.Header.Get("Location"), appRedirect) {
		loc, _ := url.Parse(resp.Header.Get("Location"))
		return loc.Query().Get("code") != "", ""
	}
	return false, body(e.t, resp)
}

func (e *env) setLoginWith(mode string) {
	e.t.Helper()
	ctx := context.Background()
	realm, _ := e.st.RealmByName(ctx, "lab")
	realm.LoginWith = mode
	if err := e.st.UpdateRealm(ctx, realm); err != nil {
		e.t.Fatal(err)
	}
}

func TestEmailLogin(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	// carol has an unverified email address.
	if err := e.st.CreateUser(ctx, &store.User{RealmID: e.realm.ID, Username: "carol", Email: "carol@example.com"}, "carols-password"); err != nil {
		t.Fatal(err)
	}

	// Default mode: username or email.
	if e.realm.LoginWith != store.LoginUsernameOrEmail {
		t.Fatalf("new realm login mode = %q", e.realm.LoginWith)
	}
	for _, id := range []string{"alice", "alice@example.com", "ALICE@Example.com"} {
		if ok, page := e.tryLogin(id, alicePW); !ok {
			t.Errorf("username_or_email: %q could not sign in: %.200s", id, page)
		}
	}
	if ok, page := e.tryLogin("carol@example.com", "carols-password"); ok {
		t.Error("unverified email signed in")
	} else if !strings.Contains(page, "Invalid username or email or password.") {
		t.Errorf("unexpected error page: %.300s", page)
	}
	if ok, _ := e.tryLogin("carol", "carols-password"); !ok {
		t.Error("carol could not sign in with her username")
	}
	if ok, _ := e.tryLogin("alice@example.com", "wrong-password"); ok {
		t.Error("wrong password accepted")
	}

	// Email only.
	e.setLoginWith(store.LoginEmail)
	if ok, _ := e.tryLogin("alice@example.com", alicePW); !ok {
		t.Error("email mode: email rejected")
	}
	if ok, _ := e.tryLogin("alice", alicePW); ok {
		t.Error("email mode: username accepted")
	}
	if ok, _ := e.tryLogin("carol@example.com", "carols-password"); ok {
		t.Error("email mode: unverified email accepted")
	}
	resp, _ := e.browser().Get(e.ts.URL + "/realms/lab/login")
	if page := body(t, resp); !strings.Contains(page, ">Email") || !strings.Contains(page, `type="email"`) {
		t.Error("email mode: login form not labelled for email")
	}

	// Username only.
	e.setLoginWith(store.LoginUsername)
	if ok, _ := e.tryLogin("alice", alicePW); !ok {
		t.Error("username mode: username rejected")
	}
	if ok, _ := e.tryLogin("alice@example.com", alicePW); ok {
		t.Error("username mode: email accepted")
	}
}

func TestEmailLoginRateLimitSharedAcrossIdentifiers(t *testing.T) {
	e := setup(t)
	// Alternate between username and email: both count against the account.
	for i := 0; i < maxFailsPerUser; i++ {
		id := "alice"
		if i%2 == 1 {
			id = "alice@example.com"
		}
		e.tryLogin(id, "wrong-password")
	}
	// A locked account answers like a wrong password (no lockout oracle).
	if ok, page := e.tryLogin("alice@example.com", alicePW); ok || !strings.Contains(page, "Invalid") {
		t.Fatal("account was not locked after failures spread over username and email")
	}
}

func TestEmailUniqueness(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	err := e.st.CreateUser(ctx, &store.User{RealmID: e.realm.ID, Username: "alice2", Email: "Alice@Example.COM"}, "password-123")
	if !errors.Is(err, store.ErrEmailTaken) {
		t.Fatalf("duplicate email (other case): %v", err)
	}
	bob := &store.User{RealmID: e.realm.ID, Username: "bob", Email: "bob@example.com"}
	if err := e.st.CreateUser(ctx, bob, "password-123"); err != nil {
		t.Fatal(err)
	}
	bob.Email = "alice@example.com"
	if err := e.st.UpdateUser(ctx, bob); !errors.Is(err, store.ErrEmailTaken) {
		t.Fatalf("update to taken email: %v", err)
	}
	// Users without email do not collide.
	for _, name := range []string{"x1", "x2"} {
		if err := e.st.CreateUser(ctx, &store.User{RealmID: e.realm.ID, Username: name}, "password-123"); err != nil {
			t.Fatalf("user without email: %v", err)
		}
	}
	// The same address in another realm is fine.
	other := e.other
	if err := e.st.CreateUser(ctx, &store.User{RealmID: other.ID, Username: "alice", Email: "alice@example.com"}, "password-123"); err != nil {
		t.Fatalf("same email in another realm: %v", err)
	}
	if err := e.st.CreateUser(ctx, &store.User{RealmID: other.ID, Username: "bad", Email: "not-an-email"}, "password-123"); err == nil {
		t.Fatal("invalid email accepted")
	}
	// Through the management API: 409 with a clear message.
	st, obj, _ := e.mgmtDo("POST", "/api/realms/lab/users", testAPIKey, map[string]any{"username": "dup", "email": "alice@example.com", "password": "password-123"})
	if st != 409 || !strings.Contains(obj["error"].(string), "email") {
		t.Fatalf("API duplicate email: %d %v", st, obj)
	}
}

func TestInvalidLoginMode(t *testing.T) {
	e := setup(t)
	if st, _, _ := e.mgmtDo("PATCH", "/api/realms/lab", testAPIKey, map[string]any{"login_with": "bogus"}); st != 400 {
		t.Fatalf("invalid login mode: %d", st)
	}
	if st, obj, _ := e.mgmtDo("PATCH", "/api/realms/lab", testAPIKey, map[string]any{"login_with": "email"}); st != 200 || obj["login_with"] != "email" {
		t.Fatalf("email-only realm: %d %v", st, obj)
	}
}
