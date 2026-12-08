package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/selgesel/miniid/internal/password"
)

type User struct {
	ID            int64
	RealmID       int64
	Sub           string // stable, opaque subject identifier
	Username      string
	Email         string
	EmailVerified bool
	FirstName     string
	LastName      string
	Groups        []string
	PasswordHash  string
	Disabled      bool
	// IsAdmin lets the user manage their own realm (its users, clients and
	// settings) in the realm's admin pages. It grants nothing elsewhere.
	IsAdmin   bool
	CreatedAt time.Time
}

func (u *User) FullName() string {
	return strings.TrimSpace(u.FirstName + " " + u.LastName)
}

func (u *User) HasPassword() bool { return u.PasswordHash != "" }

// CheckPassword verifies pw against the stored hash.
func (u *User) CheckPassword(pw string) bool {
	if u.PasswordHash == "" {
		password.VerifyDummy(pw)
		return false
	}
	ok, err := password.Verify(pw, u.PasswordHash)
	return err == nil && ok
}

const userCols = `id, realm_id, sub, username, email, email_verified, first_name, last_name, groups, password_hash, disabled, is_admin, created_at`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	var groups string
	var ev, disabled, admin int
	var created int64
	if err := row.Scan(&u.ID, &u.RealmID, &u.Sub, &u.Username, &u.Email, &ev, &u.FirstName, &u.LastName, &groups,
		&u.PasswordHash, &disabled, &admin, &created); err != nil {
		return nil, notFound(err)
	}
	_ = json.Unmarshal([]byte(groups), &u.Groups)
	u.EmailVerified, u.Disabled, u.IsAdmin = ev == 1, disabled == 1, admin == 1
	u.CreatedAt = time.Unix(created, 0)
	return &u, nil
}

func (s *Store) UserByUsername(ctx context.Context, realmID int64, username string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE realm_id = ? AND username = ?`, realmID, username))
}

func (s *Store) UserByID(ctx context.Context, realmID, id int64) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE realm_id = ? AND id = ?`, realmID, id))
}

// UserByEmail finds a user by email address, ignoring case.
func (s *Store) UserByEmail(ctx context.Context, realmID int64, email string) (*User, error) {
	email = strings.TrimSpace(email)
	if email == "" {
		return nil, ErrNotFound
	}
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE realm_id = ? AND email = ? COLLATE NOCASE`, realmID, email))
}

// UserForLogin resolves what someone typed into the login form, according
// to the realm's login mode. Email sign-in only matches verified addresses.
// With both modes enabled, a verified email match wins over a username
// match (usernames may contain "@").
func (s *Store) UserForLogin(ctx context.Context, realm *Realm, identifier string) (*User, error) {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" {
		return nil, ErrNotFound
	}
	if realm.LoginWith != LoginUsername && strings.Contains(identifier, "@") {
		u, err := s.UserByEmail(ctx, realm.ID, identifier)
		if err == nil && u.EmailVerified {
			return u, nil
		} else if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
	}
	if realm.LoginWith == LoginEmail {
		return nil, ErrNotFound
	}
	return s.UserByUsername(ctx, realm.ID, identifier)
}

func (s *Store) UserBySub(ctx context.Context, realmID int64, sub string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE realm_id = ? AND sub = ?`, realmID, sub))
}

func (s *Store) ListUsers(ctx context.Context, realmID int64) ([]*User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userCols+` FROM users WHERE realm_id = ? ORDER BY username`, realmID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func validateUser(u *User) error {
	u.Username = strings.TrimSpace(u.Username)
	u.Email = strings.TrimSpace(u.Email)
	if u.Username == "" {
		return errors.New("username is required")
	}
	if strings.ContainsAny(u.Username, " \t\r\n") {
		return errors.New("username must not contain whitespace")
	}
	// Printable characters only: invisible and control characters (zero
	// width spaces, bidi overrides, NUL...) would let two usernames look
	// identical in lists and on the login pages.
	if !printable(u.Username) || len(u.Username) > 255 {
		return errors.New("username must be at most 255 bytes of printable characters")
	}
	if !printable(u.FirstName + u.LastName) {
		return errors.New("names must contain printable characters only")
	}
	if u.Email != "" {
		at := strings.LastIndex(u.Email, "@")
		if at < 1 || at == len(u.Email)-1 || strings.ContainsAny(u.Email, " \t\r\n,;<>") || !printable(u.Email) || len(u.Email) > 254 {
			return errors.New("email address is not valid")
		}
	}
	var groups []string
	for _, g := range u.Groups {
		if g = strings.TrimSpace(g); g != "" {
			groups = append(groups, g)
		}
	}
	u.Groups = groups
	return nil
}

// CheckPasswordPolicy enforces the minimum and maximum password length.
func CheckPasswordPolicy(pw string) error {
	if utf8.RuneCountInString(pw) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	if len(pw) > password.MaxLen {
		return fmt.Errorf("password must be at most %d bytes", password.MaxLen)
	}
	return nil
}

func (s *Store) CreateUser(ctx context.Context, u *User, plainPassword string) error {
	if err := validateUser(u); err != nil {
		return err
	}
	if plainPassword != "" {
		if err := CheckPasswordPolicy(plainPassword); err != nil {
			return err
		}
		h, err := password.Hash(plainPassword)
		if err != nil {
			return err
		}
		u.PasswordHash = h
	}
	u.Sub = newUUID()
	res, err := s.db.ExecContext(ctx, `INSERT INTO users (realm_id, sub, username, email, email_verified, first_name, last_name,
		groups, password_hash, disabled, is_admin, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.RealmID, u.Sub, u.Username, u.Email, b2i(u.EmailVerified), u.FirstName, u.LastName, jsonList(u.Groups),
		u.PasswordHash, b2i(u.Disabled), b2i(u.IsAdmin), time.Now().Unix())
	if isUnique(err) {
		return uniqueErr(err)
	} else if err != nil {
		return err
	}
	u.ID, _ = res.LastInsertId()
	return nil
}

// UpdateUser saves profile fields (not the password). Disabling a user also
// ends their sessions and revokes their tokens.
func (s *Store) UpdateUser(ctx context.Context, u *User) error {
	if err := validateUser(u); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE users SET username = ?, email = ?, email_verified = ?, first_name = ?, last_name = ?,
		groups = ?, disabled = ?, is_admin = ? WHERE id = ?`,
		u.Username, u.Email, b2i(u.EmailVerified), u.FirstName, u.LastName, jsonList(u.Groups), b2i(u.Disabled), b2i(u.IsAdmin), u.ID)
	if isUnique(err) {
		return uniqueErr(err)
	} else if err != nil {
		return err
	}
	if u.Disabled {
		return s.RevokeUser(ctx, u.ID)
	}
	return nil
}

// SetPassword replaces the user's password and signs them out everywhere.
func (s *Store) SetPassword(ctx context.Context, u *User, plain string) error {
	if err := CheckPasswordPolicy(plain); err != nil {
		return err
	}
	h, err := password.Hash(plain)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, h, u.ID); err != nil {
		return err
	}
	u.PasswordHash = h
	return s.RevokeUser(ctx, u.ID)
}

func (s *Store) DeleteUser(ctx context.Context, realmID, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE realm_id = ? AND id = ?`, realmID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func printable(s string) bool {
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// RevokeUser ends all sessions and revokes all tokens of a user.
func (s *Store) RevokeUser(ctx context.Context, userID int64) error {
	for _, q := range []string{
		`DELETE FROM sessions WHERE user_id = ?`,
		`DELETE FROM refresh_tokens WHERE user_id = ?`,
		`DELETE FROM auth_codes WHERE user_id = ?`,
	} {
		if _, err := s.db.ExecContext(ctx, q, userID); err != nil {
			return err
		}
	}
	return nil
}
