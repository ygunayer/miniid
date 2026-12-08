package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// MinEncryptionKeyLen is the shortest MINIID_ENCRYPTION_KEY accepted.
const MinEncryptionKeyLen = 32

// encPrefix marks an encrypted private key in signing_keys.private_key_pem.
const encPrefix = "miniid-enc-v1:"

// ErrWrongEncryptionKey means stored keys cannot be decrypted with the
// configured encryption key.
var ErrWrongEncryptionKey = errors.New("the encryption key does not match the one the database's signing keys were encrypted with")

// keyCipher encrypts realm private keys at rest with AES-256-GCM. The AES
// key is derived from the operator's secret with HKDF-SHA256, so any long
// random string works as the secret.
type keyCipher struct{ aead cipher.AEAD }

func newKeyCipher(secret string) (*keyCipher, error) {
	if len(secret) < MinEncryptionKeyLen {
		return nil, fmt.Errorf("encryption key must be at least %d characters", MinEncryptionKeyLen)
	}
	k, err := hkdf.Key(sha256.New, []byte(secret), nil, "miniid signing keys v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &keyCipher{aead}, nil
}

// aad binds a ciphertext to its row, so encrypted keys cannot be swapped
// between realms or key IDs in the database.
func keyAAD(realmID int64, kid string) []byte {
	return []byte("signing_key|" + strconv.FormatInt(realmID, 10) + "|" + kid)
}

func (c *keyCipher) seal(plain []byte, realmID int64, kid string) string {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	ct := c.aead.Seal(nonce, nonce, plain, keyAAD(realmID, kid))
	return encPrefix + base64.StdEncoding.EncodeToString(ct)
}

func (c *keyCipher) open(stored string, realmID int64, kid string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, encPrefix))
	if err != nil || len(raw) < c.aead.NonceSize() {
		return nil, fmt.Errorf("signing key %s: corrupt ciphertext", kid)
	}
	n := c.aead.NonceSize()
	plain, err := c.aead.Open(nil, raw[:n], raw[n:], keyAAD(realmID, kid))
	if err != nil {
		return nil, ErrWrongEncryptionKey
	}
	return plain, nil
}

// encryptStoredKeys encrypts private keys stored in plaintext by an older
// miniid, and checks that already-encrypted keys open with this key, so a
// wrong MINIID_ENCRYPTION_KEY fails at startup rather than at first login.
func (c *keyCipher) encryptStoredKeys(db *sql.DB) error {
	ctx := context.Background()
	rows, err := db.QueryContext(ctx, `SELECT id, realm_id, kid, private_key_pem FROM signing_keys`)
	if err != nil {
		return err
	}
	type row struct {
		id, realm int64
		kid, val  string
	}
	var plain []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.realm, &r.kid, &r.val); err != nil {
			rows.Close()
			return err
		}
		if strings.HasPrefix(r.val, encPrefix) {
			if _, err := c.open(r.val, r.realm, r.kid); err != nil {
				rows.Close()
				return err
			}
			continue
		}
		plain = append(plain, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(plain) == 0 {
		return nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range plain {
		if _, err := tx.ExecContext(ctx, `UPDATE signing_keys SET private_key_pem = ? WHERE id = ?`,
			c.seal([]byte(r.val), r.realm, r.kid), r.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
