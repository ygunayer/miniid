package config

// These tests come from a security review. Each "Fixed" comment describes
// an issue as it was found (in the present tense of the code at the time)
// and the test now guards the fix; "Held up" tests cover attacks that
// already failed during the review.

import (
	"os"
	"path/filepath"
	"testing"
)

func writeEnv(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(".", ".env"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Fixed: godotenv expands $VAR / ${VAR} inside unquoted (and double-quoted) values.
// A secret containing '$' is silently replaced by a different, shorter
// value: the key the operator wrote is not the one that is set.
func TestConfigSecurity_DollarInSecretSilentlyTruncated(t *testing.T) {
	clean(t)
	const enc = "Correct-Horse$Battery-Staple-0123"
	const key = "abcdefghijklmnopqrstuvwxyz$ABCDEFGH"
	writeEnv(t, "MINIID_ENCRYPTION_KEY="+enc+"\nMINIID_MANAGEMENT_API_KEY="+key+"\n")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.EncryptionKey != enc || c.ManagementAPIKey != key {
		t.Fatalf("secrets mangled by .env variable expansion: encryption key %q (wrote %q), API key %q (wrote %q)",
			c.EncryptionKey, enc, c.ManagementAPIKey, key)
	}
}

// Fixed: MINIID_PUBLIC_URL may carry userinfo ("https://user:pass@host"). It becomes
// part of every issuer/endpoint URL published in discovery documents and SAML
// metadata, and is logged at startup ("public_url").
func TestConfigSecurity_PublicURLWithUserinfoAccepted(t *testing.T) {
	clean(t)
	t.Setenv("MINIID_PUBLIC_URL", "https://proxyuser:s3cret@id.example.com")
	if c, err := Load(); err == nil {
		t.Fatalf("public URL with credentials accepted: %s", c.PublicURL)
	}
}

// Held up: real environment variables win over .env.
func TestConfigSecurity_EnvBeatsDotEnv(t *testing.T) {
	clean(t)
	writeEnv(t, "MINIID_MANAGEMENT_API_KEY=from-file-from-file-from-file\n")
	t.Setenv("MINIID_MANAGEMENT_API_KEY", "from-env-from-env-from-env-xx")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.ManagementAPIKey != "from-env-from-env-from-env-xx" {
		t.Fatalf("got %q", c.ManagementAPIKey)
	}
}

var startWD, _ = os.Getwd()

func origWD(t *testing.T) string { return startWD }

// Fixed: .env values are literal: no $ expansion, quotes as documented.
func TestConfigSecurity_DotenvLiteralValues(t *testing.T) {
	clean(t)
	writeEnv(t, "MINIID_ENCRYPTION_KEY=\"a$HOME\\\"b\" # comment\n"+
		"MINIID_DB_PATH='${X}#y'\nexport MINIID_MANAGEMENT_API_KEY=  root$1 # note\n")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.EncryptionKey != `a$HOME"b` || c.DBPath != "${X}#y" || c.ManagementAPIKey != "root$1" {
		t.Fatalf("got %q %q %q", c.EncryptionKey, c.DBPath, c.ManagementAPIKey)
	}
	writeEnv(t, "MINIID_DB_PATH='unterminated\n")
	if _, err := Load(); err == nil {
		t.Fatal("unterminated quote accepted")
	}
}
