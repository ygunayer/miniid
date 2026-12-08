// Package password hashes and verifies user passwords with Argon2id,
// encoded in the PHC string format.
package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Parameters follow the OWASP guidance for Argon2id (memory-hard, modest
// iteration count), sized for a small self-hosted server.
const (
	memoryKiB   = 64 * 1024
	iterations  = 2
	parallelism = 2
	saltLen     = 16
	keyLen      = 32
)

var b64 = base64.RawStdEncoding

// MaxLen bounds password length so a huge input cannot make hashing costly.
const MaxLen = 1024

// slots bounds how many Argon2 computations run at once. Each one allocates
// 64 MiB, so unbounded concurrency would let a burst of login attempts
// exhaust memory; extra callers wait for a free slot instead.
var slots = make(chan struct{}, max(2, runtime.NumCPU()/2))

func idKey(pw, salt []byte, t, m uint32, p uint8, n uint32) []byte {
	slots <- struct{}{}
	defer func() { <-slots }()
	return argon2.IDKey(pw, salt, t, m, p, n)
}

// Hash returns a PHC-formatted Argon2id hash of pw.
func Hash(pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := idKey([]byte(pw), salt, iterations, memoryKiB, parallelism, keyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memoryKiB, iterations, parallelism, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// Verify reports whether pw matches the encoded hash.
func Verify(pw, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("password: unsupported hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, errors.New("password: unsupported argon2 version")
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, fmt.Errorf("password: bad parameters: %w", err)
	}
	salt, err := b64.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := b64.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	if m > 1<<20 || t > 16 || p == 0 || len(salt) < 8 || len(want) < 16 || len(want) > 64 {
		return false, errors.New("password: hash parameters out of range")
	}
	if len(pw) > MaxLen {
		return false, nil
	}
	got := idKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

var dummyHash, _ = Hash("miniid-dummy-password")

// VerifyDummy burns the same CPU as a real verification. Call it when the
// user does not exist so response timing does not reveal valid usernames.
func VerifyDummy(pw string) { _, _ = Verify(pw, dummyHash) }
