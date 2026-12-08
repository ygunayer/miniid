package store

// These tests come from a security review. Each "Fixed" comment describes
// an issue as it was found (in the present tense of the code at the time)
// and the test now guards the fix; "Held up" tests cover attacks that
// already failed during the review.

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func secStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sec.db")
	s, err := Open(path, testEncKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}

// Fixed: The database (and its -wal/-shm files) holds every realm's RSA signing
// key in plaintext PEM plus password hashes. It is created with the process
// umask (typically 0644), i.e. readable by every local user, who can then
// forge ID tokens / SAML assertions for any realm.
func TestStoreSecurity_DBFileWorldReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not meaningful on Windows; run on Linux/macOS (umask 022) to see the failure")
	}
	s, path := secStore(t)
	if _, err := s.CreateRealm(context.Background(), "lab", ""); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + "-wal"} {
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s created with mode %v: group/world can read signing keys", filepath.Base(p), fi.Mode().Perm())
		}
	}
}

// Fixed: a copy of the database alone does not yield the private
// signing keys: they are encrypted with MINIID_ENCRYPTION_KEY, bound to
// their row, and a different key cannot open them.
func TestStoreSecurity_SigningKeysEncryptedAtRest(t *testing.T) {
	s, path := secStore(t)
	ctx := context.Background()
	realm, err := s.CreateRealm(ctx, "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := s.db.QueryRowContext(ctx, `SELECT private_key_pem FROM signing_keys LIMIT 1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if blk, _ := pem.Decode([]byte(stored)); blk != nil {
		t.Fatal("private signing key stored as plaintext PEM")
	}
	if keys, err := s.SigningKeys(ctx, realm.ID); err != nil || len(keys) != 1 || keys[0].Private == nil {
		t.Fatalf("keys do not decrypt with the right key: %v", err)
	}
	s.Close()
	if _, err := Open(path, "a-different-encryption-key-0123456789"); err == nil {
		t.Fatal("database opened with the wrong encryption key")
	}
	if _, err := Open(path, "short"); err == nil {
		t.Fatal("short encryption key accepted")
	}
}

// Fixed: plaintext keys left by an older miniid are encrypted on open.
func TestStoreSecurity_PlaintextKeysMigrated(t *testing.T) {
	s, path := secStore(t)
	ctx := context.Background()
	realm, _ := s.CreateRealm(ctx, "lab", "")
	keys, _ := s.SigningKeys(ctx, realm.ID)
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(keys[0].Private)})
	if _, err := s.db.ExecContext(ctx, `UPDATE signing_keys SET private_key_pem = ?`, string(privPEM)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := Open(path, testEncKey)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	var stored string
	_ = s2.db.QueryRowContext(ctx, `SELECT private_key_pem FROM signing_keys LIMIT 1`).Scan(&stored)
	if blk, _ := pem.Decode([]byte(stored)); blk != nil {
		t.Fatal("plaintext key not migrated")
	}
	if k2, err := s2.SigningKeys(ctx, realm.ID); err != nil || !k2[0].Private.Equal(keys[0].Private) {
		t.Fatalf("migrated key differs: %v", err)
	}
}
