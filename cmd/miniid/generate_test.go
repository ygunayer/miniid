package main

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/selgesel/miniid/internal/config"
)

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var b bytes.Buffer
	err := generate(&b, args)
	return strings.TrimSuffix(b.String(), "\n"), err
}

func TestGenerateKeys(t *testing.T) {
	seen := map[string]bool{}
	for _, kind := range []string{"api-key", "encryption-key", "secret"} {
		for range 20 {
			v, err := run(t, kind)
			if err != nil {
				t.Fatal(err)
			}
			if raw, err := base64.RawURLEncoding.DecodeString(v); err != nil || len(raw) != 32 {
				t.Fatalf("%s: %q is not 32 bytes of base64url (%v)", kind, v, err)
			}
			if len(v) < config.MinAPIKeyLen || len(v) < config.MinEncryptionKeyLen {
				t.Fatalf("%s: %q too short for the config minimums", kind, v)
			}
			if seen[v] {
				t.Fatalf("%s: repeated value %q", kind, v)
			}
			seen[v] = true
		}
	}
	v, err := run(t, "secret", "--bytes", "64")
	if raw, _ := base64.RawURLEncoding.DecodeString(v); err != nil || len(raw) != 64 {
		t.Fatalf("secret --bytes 64: %q %v", v, err)
	}
}

func TestGeneratePassword(t *testing.T) {
	v, err := run(t, "password")
	if err != nil || len(v) != defaultPasswordLen {
		t.Fatalf("password: %q %v", v, err)
	}
	v, err = run(t, "password", "--length", "40")
	if err != nil || len(v) != 40 {
		t.Fatalf("password --length 40: %q %v", v, err)
	}
	for _, c := range v {
		if !strings.ContainsRune(passwordAlphabet, c) {
			t.Fatalf("character %q outside the alphabet", c)
		}
	}
	// Every symbol shows up over many draws: no truncated alphabet.
	all, _ := run(t, "password", "--length", "256")
	for range 20 {
		more, _ := run(t, "password", "--length", "256")
		all += more
	}
	for _, c := range passwordAlphabet {
		if !strings.ContainsRune(all, c) {
			t.Fatalf("symbol %q never generated", c)
		}
	}
}

func TestGenerateEnv(t *testing.T) {
	v, err := run(t, "env")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(v, "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "MINIID_MANAGEMENT_API_KEY=") ||
		!strings.HasPrefix(lines[1], "MINIID_ENCRYPTION_KEY=") {
		t.Fatalf("env: %q", v)
	}
	// The output is a valid configuration for serve.
	c := &config.Config{ManagementAPIKey: strings.SplitN(lines[0], "=", 2)[1], EncryptionKey: strings.SplitN(lines[1], "=", 2)[1]}
	if err := c.ValidateServe(); err != nil {
		t.Fatalf("generated keys rejected: %v", err)
	}
}

func TestGenerateRejects(t *testing.T) {
	for _, args := range [][]string{
		{}, {"nope"}, {"api-key", "extra"}, {"api-key", "--bytes", "64"},
		{"secret", "--bytes", "8"}, {"secret", "--bytes", "4096"},
		{"password", "--length", "8"}, {"password", "--length", "1000"}, {"password", "--length", "x"},
	} {
		if v, err := run(t, args...); err == nil {
			t.Errorf("%v accepted: %q", args, v)
		}
	}
}
