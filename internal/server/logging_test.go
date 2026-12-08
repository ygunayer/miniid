package server

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

// take returns what was logged since the last call.
func (s *syncBuffer) take() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.b.String()
	s.b.Reset()
	return out
}

func captureLog(e *env) *syncBuffer {
	buf := &syncBuffer{}
	e.srv.log = slog.New(slog.NewTextHandler(buf, nil))
	return buf
}

func wantLog(t *testing.T, got string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(got, p) {
			t.Errorf("log lacks %q:\n%s", p, got)
		}
	}
}

func TestAccessLog(t *testing.T) {
	e := setup(t)
	logs := captureLog(e)
	get := func(u string) {
		t.Helper()
		resp, err := noFollow().Get(u)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	// Opening the authorization endpoint directly: the log says why it failed.
	get(e.ts.URL + "/realms/lab/protocol/openid-connect/auth")
	wantLog(t, logs.take(), "level=WARN", "server=http", "method=GET", "path=/realms/lab/protocol/openid-connect/auth",
		"status=400", "realm=lab", "has no client_id")

	get(e.authURL("nope", nil))
	wantLog(t, logs.take(), "status=400", "client_id=nope", `error="Unknown client."`)

	get(e.authURL("homelab-oidc", url.Values{"redirect_uri": {"https://evil.test/cb"}}))
	wantLog(t, logs.take(), "status=400", "redirect_uri=https://evil.test/cb", "registered="+appRedirect)

	// Errors returned to the app are logged with their OAuth code.
	get(e.authURL("homelab-oidc", url.Values{"scope": {"profile"}}))
	wantLog(t, logs.take(), "level=INFO", "status=302", "oauth_error=invalid_scope")

	get(e.ts.URL + "/realms/missing/account")
	wantLog(t, logs.take(), "status=404", `error="no such realm"`)

	// Token endpoint: the reason client authentication failed.
	if st, _ := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {"SECRET-CODE"}}, "homelab-oidc", "WRONG-SECRET"); st != 401 {
		t.Fatalf("token with wrong secret: %d", st)
	}
	got := logs.take()
	wantLog(t, got, "status=401", "oauth_error=invalid_client", `reason="wrong or missing client secret"`)
	if strings.Contains(got, "SECRET-CODE") || strings.Contains(got, "WRONG-SECRET") {
		t.Errorf("request secrets logged:\n%s", got)
	}

	// Query strings are not logged: they carry codes and state.
	get(e.authURL("homelab-oidc", url.Values{"state": {"SECRET-STATE"}}))
	if got := logs.take(); strings.Contains(got, "SECRET-STATE") {
		t.Errorf("query string logged:\n%s", got)
	}

	// Management: errors are logged with their message, health checks only on failure.
	e.mgmtDo("GET", "/api/realms", "wrong-key", nil)
	wantLog(t, logs.take(), "server=management", "status=401", `error="missing or invalid API key"`)
	e.mgmtDo("GET", "/api/realms/nope", testAPIKey, nil)
	wantLog(t, logs.take(), "status=404", `error="not found"`)
	resp, err := http.Get(e.mgmt.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := logs.take(); got != "" {
		t.Errorf("healthy /healthz logged:\n%s", got)
	}
}
