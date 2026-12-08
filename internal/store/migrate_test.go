package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

// The realms and users tables as the first miniid version created them.
const oldSchema = `
CREATE TABLE realms (
	id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL DEFAULT '',
	logo_url TEXT NOT NULL DEFAULT '', custom_css TEXT NOT NULL DEFAULT '',
	access_token_ttl INTEGER NOT NULL DEFAULT 300, refresh_token_ttl INTEGER NOT NULL DEFAULT 2592000,
	session_ttl INTEGER NOT NULL DEFAULT 604800, created_at INTEGER NOT NULL
);
CREATE TABLE users (
	id INTEGER PRIMARY KEY, realm_id INTEGER NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
	sub TEXT NOT NULL UNIQUE, username TEXT NOT NULL COLLATE NOCASE, email TEXT NOT NULL DEFAULT '',
	email_verified INTEGER NOT NULL DEFAULT 0, first_name TEXT NOT NULL DEFAULT '', last_name TEXT NOT NULL DEFAULT '',
	groups TEXT NOT NULL DEFAULT '[]', password_hash TEXT NOT NULL DEFAULT '', is_admin INTEGER NOT NULL DEFAULT 0,
	disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, UNIQUE (realm_id, username)
);
INSERT INTO realms (name, created_at) VALUES ('lab', 0);
`

func oldDB(t *testing.T, extra string) string {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(oldSchema + extra); err != nil {
		t.Fatal(err)
	}
	db.Close()
	return path
}

func TestMigrateOldDatabase(t *testing.T) {
	st, err := Open(oldDB(t, `INSERT INTO users (realm_id, sub, username, email, created_at) VALUES (1, 's1', 'a', 'a@x.test', 0);`), testEncKey)
	if err != nil {
		t.Fatalf("open old database: %v", err)
	}
	defer st.Close()
	r, err := st.RealmByName(context.Background(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	if r.LoginWith != LoginUsernameOrEmail {
		t.Fatalf("migrated realm: %+v", r)
	}
}

// A database from when miniid had a master realm loses the master flag: the
// former master realm becomes an ordinary one, and its administrators stay
// administrators of that realm only.
func TestMigrateDropsMasterKeepsAdmins(t *testing.T) {
	path := oldDB(t, `ALTER TABLE realms ADD COLUMN is_master INTEGER NOT NULL DEFAULT 0;
		CREATE UNIQUE INDEX realms_one_master ON realms(is_master) WHERE is_master = 1;
		UPDATE realms SET is_master = 1;
		INSERT INTO users (realm_id, sub, username, is_admin, created_at) VALUES (1, 's1', 'root', 1, 0);`)
	st, err := Open(path, testEncKey)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	var n int
	st.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('realms') WHERE name = 'is_master'`).Scan(&n)
	if n != 0 {
		t.Error("realms.is_master still exists")
	}
	ctx := context.Background()
	r, _ := st.RealmByName(ctx, "lab")
	if u, err := st.UserByUsername(ctx, r.ID, "root"); err != nil || !u.IsAdmin {
		t.Fatalf("admin flag lost: %v %+v", err, u)
	}
	if err := st.DeleteRealm(ctx, "lab"); err != nil {
		t.Errorf("former master realm cannot be deleted: %v", err)
	}
}

// A database migrated while the admin flag was gone gets it back, off.
func TestMigrateAddsAdminFlag(t *testing.T) {
	path := oldDB(t, `ALTER TABLE users DROP COLUMN is_admin;
		INSERT INTO users (realm_id, sub, username, created_at) VALUES (1, 's1', 'alice', 0);`)
	st, err := Open(path, testEncKey)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	ctx := context.Background()
	r, _ := st.RealmByName(ctx, "lab")
	u, err := st.UserByUsername(ctx, r.ID, "alice")
	if err != nil || u.IsAdmin {
		t.Fatalf("got %v %+v", err, u)
	}
	u.IsAdmin = true
	if err := st.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if u, _ := st.UserByUsername(ctx, r.ID, "alice"); !u.IsAdmin {
		t.Fatal("admin flag not saved")
	}
}

func TestMigrateRefusesDuplicateEmails(t *testing.T) {
	_, err := Open(oldDB(t, `INSERT INTO users (realm_id, sub, username, email, created_at) VALUES
		(1, 's1', 'a', 'same@x.test', 0), (1, 's2', 'b', 'SAME@x.test', 0);`), testEncKey)
	if err == nil || !strings.Contains(err.Error(), "share an address") {
		t.Fatalf("expected a clear duplicate-email error, got %v", err)
	}
}

const testEncKey = "test-encryption-key-0123456789abcdef"
