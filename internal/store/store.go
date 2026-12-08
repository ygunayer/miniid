// Package store persists realms, clients, users, sessions and tokens in SQLite.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a lookup matches no row.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when an insert or update would violate a uniqueness rule.
var ErrConflict = errors.New("already exists")

// ErrEmailTaken is returned when another user of the realm has the email address.
var ErrEmailTaken = errors.New("another user in this realm already has that email address")

type Store struct {
	db   *sql.DB
	keys *keyCipher
}

const schema = `
CREATE TABLE IF NOT EXISTS realms (
	id                INTEGER PRIMARY KEY,
	name              TEXT NOT NULL UNIQUE,
	display_name      TEXT NOT NULL DEFAULT '',
	logo_url          TEXT NOT NULL DEFAULT '',
	custom_css        TEXT NOT NULL DEFAULT '',
	access_token_ttl  INTEGER NOT NULL DEFAULT 300,
	refresh_token_ttl INTEGER NOT NULL DEFAULT 2592000,
	session_ttl       INTEGER NOT NULL DEFAULT 604800,
	login_with        TEXT NOT NULL DEFAULT 'username_or_email',
	created_at        INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS signing_keys (
	id              INTEGER PRIMARY KEY,
	realm_id        INTEGER NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
	kid             TEXT NOT NULL UNIQUE,
	private_key_pem TEXT NOT NULL,
	certificate_pem TEXT NOT NULL,
	active          INTEGER NOT NULL DEFAULT 1,
	created_at      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS clients (
	id                        INTEGER PRIMARY KEY,
	realm_id                  INTEGER NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
	client_id                 TEXT NOT NULL,
	protocol                  TEXT NOT NULL CHECK (protocol IN ('oidc', 'saml')),
	name                      TEXT NOT NULL DEFAULT '',
	secret_hash               TEXT NOT NULL DEFAULT '',
	redirect_uris             TEXT NOT NULL DEFAULT '[]',
	post_logout_redirect_uris TEXT NOT NULL DEFAULT '[]',
	saml_metadata             TEXT NOT NULL DEFAULT '',
	saml_nameid               TEXT NOT NULL DEFAULT 'email',
	created_at                INTEGER NOT NULL,
	UNIQUE (realm_id, client_id)
);
CREATE TABLE IF NOT EXISTS users (
	id             INTEGER PRIMARY KEY,
	realm_id       INTEGER NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
	sub            TEXT NOT NULL UNIQUE,
	username       TEXT NOT NULL COLLATE NOCASE,
	email          TEXT NOT NULL DEFAULT '',
	email_verified INTEGER NOT NULL DEFAULT 0,
	first_name     TEXT NOT NULL DEFAULT '',
	last_name      TEXT NOT NULL DEFAULT '',
	groups         TEXT NOT NULL DEFAULT '[]',
	password_hash  TEXT NOT NULL DEFAULT '',
	disabled       INTEGER NOT NULL DEFAULT 0,
	is_admin       INTEGER NOT NULL DEFAULT 0,
	created_at     INTEGER NOT NULL,
	UNIQUE (realm_id, username)
);
CREATE TABLE IF NOT EXISTS sessions (
	id_hash    TEXT PRIMARY KEY,
	realm_id   INTEGER NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	csrf       TEXT NOT NULL,
	auth_time  INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_codes (
	code_hash             TEXT PRIMARY KEY,
	client_pk             INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
	user_id               INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	session_hash          TEXT NOT NULL,
	redirect_uri          TEXT NOT NULL,
	scope                 TEXT NOT NULL,
	nonce                 TEXT NOT NULL,
	code_challenge        TEXT NOT NULL,
	code_challenge_method TEXT NOT NULL,
	auth_time             INTEGER NOT NULL,
	expires_at            INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
	token_hash   TEXT PRIMARY KEY,
	client_pk    INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
	user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	session_hash TEXT NOT NULL,
	scope        TEXT NOT NULL,
	nonce        TEXT NOT NULL,
	auth_time    INTEGER NOT NULL,
	expires_at   INTEGER NOT NULL
);
`

// indexes run after migrations, since they may use columns that older
// databases only get from a migration.
const indexes = `
CREATE INDEX IF NOT EXISTS refresh_tokens_session ON refresh_tokens(session_hash);
CREATE UNIQUE INDEX IF NOT EXISTS users_email ON users(realm_id, email COLLATE NOCASE) WHERE email <> '';
`

// addedColumns lists columns added after the first schema, for databases
// created by an older miniid.
var addedColumns = []struct{ table, column, def string }{
	{"realms", "login_with", "TEXT NOT NULL DEFAULT 'username_or_email'"},
	{"realms", "pairwise_secret", "TEXT NOT NULL DEFAULT ''"},
	{"clients", "saml_attributes", `TEXT NOT NULL DEFAULT '["username","email","name","groups"]'`},
	// Realm administrators. Databases from before the master realm was
	// removed keep their flags: those admins administer that realm only.
	{"users", "is_admin", "INTEGER NOT NULL DEFAULT 0"},
}

// droppedColumns lists columns older databases have that miniid no longer
// uses (the master realm flag), with indexes on them.
var droppedColumns = []struct{ table, column, index string }{
	{"realms", "is_master", "realms_one_master"},
}

func migrate(db *sql.DB) error {
	for _, c := range droppedColumns {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, c.table, c.column).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		if c.index != "" {
			if _, err := db.Exec(`DROP INDEX IF EXISTS ` + c.index); err != nil {
				return fmt.Errorf("drop index %s: %w", c.index, err)
			}
		}
		if _, err := db.Exec(`ALTER TABLE ` + c.table + ` DROP COLUMN ` + c.column); err != nil {
			return fmt.Errorf("drop %s.%s: %w", c.table, c.column, err)
		}
	}
	for _, c := range addedColumns {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, c.table, c.column).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := db.Exec(`ALTER TABLE ` + c.table + ` ADD COLUMN ` + c.column + ` ` + c.def); err != nil {
				return fmt.Errorf("add %s.%s: %w", c.table, c.column, err)
			}
		}
	}
	if err := fillPairwiseSecrets(db); err != nil {
		return err
	}
	if _, err := db.Exec(indexes); err != nil {
		if isUnique(err) {
			return fmt.Errorf("cannot make email addresses unique per realm, because some users of one realm share an address; give them distinct addresses first (%w)", err)
		}
		return err
	}
	return nil
}

// Open opens (creating if needed) the SQLite database at path and applies
// the schema. encryptionKey protects the realms' private signing keys at
// rest; it must be the same on every start.
func Open(path, encryptionKey string) (*Store, error) {
	keys, err := newKeyCipher(encryptionKey)
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(path, "?#") {
		// They would be read as connection options.
		return nil, fmt.Errorf("database path %q must not contain '?' or '#'", path)
	}
	// The database holds signing keys and password hashes: create it
	// readable by its owner only (SQLite gives -wal and -shm the same mode).
	if path != ":memory:" {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return nil, err
		}
		f.Close()
	}
	// secure_delete overwrites deleted content (old keys, sessions) instead
	// of leaving it in free pages of the file.
	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=secure_delete(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// SQLite allows one writer at a time; a single connection keeps
	// transactions simple and is plenty for a home lab.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate database: %w", err)
	}
	if err := keys.encryptStoredKeys(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("signing keys: %w", err)
	}
	// Push any rewritten pages out of the WAL file.
	_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return &Store{db: db, keys: keys}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// Ping checks that the database answers.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.db.QueryRowContext(ctx, "SELECT 1").Scan(&one)
}

// Cleanup deletes expired codes, sessions and refresh tokens.
func (s *Store) Cleanup(ctx context.Context) error {
	now := time.Now().Unix()
	for _, q := range []string{
		`DELETE FROM auth_codes WHERE expires_at < ?`,
		`DELETE FROM refresh_tokens WHERE expires_at < ?`,
		`DELETE FROM sessions WHERE expires_at < ?`,
	} {
		if _, err := s.db.ExecContext(ctx, q, now); err != nil {
			return err
		}
	}
	return nil
}

// RandomToken returns a URL-safe random string carrying n bytes of entropy.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken returns the hex SHA-256 of a high-entropy token. Tokens are
// stored only as hashes so a leaked database does not yield live credentials.
func HashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func newUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// uniqueErr maps a uniqueness violation on users to the matching error.
func uniqueErr(err error) error {
	if strings.Contains(err.Error(), "users.email") {
		return ErrEmailTaken
	}
	return ErrConflict
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// fillPairwiseSecrets gives realms created before pairwise_secret existed
// a random secret of their own.
func fillPairwiseSecrets(db *sql.DB) error {
	rows, err := db.Query(`SELECT id FROM realms WHERE pairwise_secret = ''`)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		if _, err := db.Exec(`UPDATE realms SET pairwise_secret = ? WHERE id = ?`, RandomToken(32), id); err != nil {
			return err
		}
	}
	return nil
}
