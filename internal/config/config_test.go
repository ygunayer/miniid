package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var allVars = []string{"MINIID_ENV_FILE", "MINIID_DB_PATH", "MINIID_HTTP_HOST", "MINIID_HTTP_PORT", "MINIID_PUBLIC_URL", "MINIID_TRUST_PROXY",
	"MINIID_MANAGEMENT_PORT", "MINIID_MANAGEMENT_API_KEY", "MINIID_ENCRYPTION_KEY",
	"MINIID_MANAGEMENT_API_KEY_FILE", "MINIID_ENCRYPTION_KEY_FILE",
	"MINIID_MASTER_REALM_NAME", "MINIID_MASTER_REALM_INITIAL_ADMIN_USERNAME",
	"MINIID_MASTER_REALM_INITIAL_ADMIN_PASSWORD", "MINIID_MASTER_REALM_INITIAL_ADMIN_PASSWORD_FILE"}

// clean unsets every MINIID_ variable for the test and restores them after.
func clean(t *testing.T) {
	for _, k := range allVars {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	t.Chdir(t.TempDir())
}

func TestDefaults(t *testing.T) {
	clean(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.HTTPAddr() != "127.0.0.1:8080" || c.HealthURL() != "http://127.0.0.1:8081/healthz" || c.ManagementPort != 8081 || c.PublicURL.String() != "http://localhost:8080" || c.DBPath != "miniid.db" {
		t.Fatalf("defaults: %+v", c)
	}
	// The API key and encryption key have no defaults: serve refuses to start.
	err = c.ValidateServe()
	for _, name := range []string{"MINIID_MANAGEMENT_API_KEY", "MINIID_ENCRYPTION_KEY"} {
		if err == nil || !strings.Contains(err.Error(), name+" is required") {
			t.Errorf("missing %s not reported: %v", name, err)
		}
	}
}

func TestHTTPHost(t *testing.T) {
	for host, want := range map[string]string{
		"0.0.0.0":   "0.0.0.0:8080",
		"::":        "[::]:8080",
		"::1":       "[::1]:8080",
		"10.0.0.5":  "10.0.0.5:8080",
		"localhost": "localhost:8080",
	} {
		clean(t)
		t.Setenv("MINIID_HTTP_HOST", host)
		c, err := Load()
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if c.HTTPAddr() != want {
			t.Errorf("%s: addr %s", host, c.HTTPAddr())
		}
	}
	clean(t)
	t.Setenv("MINIID_HTTP_HOST", "[::1]:80")
	if _, err := Load(); err == nil {
		t.Error("host with brackets and port accepted")
	}
}

func TestValidateServe(t *testing.T) {
	valid := func() *Config {
		return &Config{ManagementAPIKey: strings.Repeat("k", MinAPIKeyLen), EncryptionKey: strings.Repeat("e", MinEncryptionKeyLen)}
	}
	if err := valid().ValidateServe(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	short := valid()
	short.ManagementAPIKey = "short"
	if err := short.ValidateServe(); err == nil {
		t.Error("short API key accepted")
	}
}

func TestRemovedVariables(t *testing.T) {
	clean(t)
	if got := SetRemovedVariables(); len(got) != 0 {
		t.Fatalf("nothing set, got %v", got)
	}
	// From .env too, since Load copies it into the environment.
	if err := os.WriteFile(".env", []byte("MINIID_MASTER_REALM_NAME=corp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MINIID_MASTER_REALM_INITIAL_ADMIN_PASSWORD_FILE", "old-pw-file")
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
	got := SetRemovedVariables()
	if len(got) != 2 || got[0] != "MINIID_MASTER_REALM_NAME" || got[1] != "MINIID_MASTER_REALM_INITIAL_ADMIN_PASSWORD_FILE" {
		t.Fatalf("got %v", got)
	}
}

func TestDotenvAndPrecedence(t *testing.T) {
	clean(t)
	env := "# comment\nMINIID_HTTP_PORT=9000\nMINIID_PUBLIC_URL=\"https://id.example.com/\"\n" +
		"export MINIID_DB_PATH=/data/id.db\nMINIID_ENCRYPTION_KEY='p#ss word'\nMINIID_MANAGEMENT_API_KEY=from-file\n"
	if err := os.WriteFile(filepath.Join(".", ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MINIID_MANAGEMENT_API_KEY", "from-env")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.HTTPPort != 9000 || c.PublicURL.String() != "https://id.example.com" || c.DBPath != "/data/id.db" ||
		c.EncryptionKey != "p#ss word" {
		t.Fatalf("from .env: %+v", c)
	}
	if c.ManagementAPIKey != "from-env" {
		t.Fatalf("real env should win over .env, got %q", c.ManagementAPIKey)
	}
}

func TestInvalid(t *testing.T) {
	for k, v := range map[string]string{
		"MINIID_HTTP_PORT":   "http",
		"MINIID_PUBLIC_URL":  "id.example.com",
		"MINIID_TRUST_PROXY": "yes please",
	} {
		t.Run(k, func(t *testing.T) {
			clean(t)
			t.Setenv(k, v)
			if _, err := Load(); err == nil {
				t.Fatalf("%s=%q accepted", k, v)
			}
		})
	}
	t.Run("same ports", func(t *testing.T) {
		clean(t)
		t.Setenv("MINIID_HTTP_PORT", "8081")
		if _, err := Load(); err == nil {
			t.Fatal("equal ports accepted")
		}
	})
	t.Run("missing explicit env file", func(t *testing.T) {
		clean(t)
		t.Setenv("MINIID_ENV_FILE", "nope.env")
		if _, err := Load(); err == nil {
			t.Fatal("missing MINIID_ENV_FILE accepted")
		}
	})
}

func TestSecretFiles(t *testing.T) {
	clean(t)
	if err := os.WriteFile("key", []byte("from-file-key-0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("pw", []byte("  spaced pass \r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MINIID_MANAGEMENT_API_KEY_FILE", "key")
	t.Setenv("MINIID_ENCRYPTION_KEY_FILE", "pw")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.ManagementAPIKey != "from-file-key-0123456789abcdef" || c.EncryptionKey != "spaced pass" {
		t.Fatalf("got %q / %q", c.ManagementAPIKey, c.EncryptionKey)
	}
	t.Setenv("MINIID_MANAGEMENT_API_KEY", "also-set-directly-0123456789")
	if _, err := Load(); err == nil {
		t.Fatal("both NAME and NAME_FILE accepted")
	}
	clean(t)
	t.Setenv("MINIID_ENCRYPTION_KEY_FILE", "missing-file")
	if _, err := Load(); err == nil {
		t.Fatal("missing _FILE accepted")
	}
}

func TestEncryptionKeyRequired(t *testing.T) {
	c := &Config{ManagementAPIKey: strings.Repeat("k", MinAPIKeyLen)}
	if err := c.ValidateServe(); err == nil || !strings.Contains(err.Error(), "MINIID_ENCRYPTION_KEY") {
		t.Fatalf("missing encryption key: %v", err)
	}
	c.EncryptionKey = "short"
	if err := c.ValidateServe(); err == nil {
		t.Fatal("short encryption key accepted")
	}
	c.EncryptionKey = c.ManagementAPIKey + strings.Repeat("x", 8)
	c.ManagementAPIKey = c.EncryptionKey
	if err := c.ValidateServe(); err == nil {
		t.Fatal("encryption key equal to API key accepted")
	}
}
