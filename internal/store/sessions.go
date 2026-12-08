package store

import (
	"context"
	"time"
)

// Session is a signed-in browser for one realm (single sign-on).
type Session struct {
	IDHash    string
	RealmID   int64
	UserID    int64
	CSRF      string
	AuthTime  time.Time
	ExpiresAt time.Time
}

// CreateSession starts a session and returns the plain token to put in a cookie.
func (s *Store) CreateSession(ctx context.Context, realm *Realm, userID int64) (token string, sess *Session, err error) {
	token = RandomToken(32)
	now := time.Now()
	sess = &Session{
		IDHash:    HashToken(token),
		RealmID:   realm.ID,
		UserID:    userID,
		CSRF:      RandomToken(24),
		AuthTime:  now,
		ExpiresAt: now.Add(realm.SessionTTL),
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO sessions (id_hash, realm_id, user_id, csrf, auth_time, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
		sess.IDHash, sess.RealmID, sess.UserID, sess.CSRF, sess.AuthTime.Unix(), sess.ExpiresAt.Unix())
	return token, sess, err
}

// SessionByToken returns the live session for a cookie token.
func (s *Store) SessionByToken(ctx context.Context, realmID int64, token string) (*Session, error) {
	var sess Session
	var at, exp int64
	err := s.db.QueryRowContext(ctx, `SELECT id_hash, realm_id, user_id, csrf, auth_time, expires_at FROM sessions
		WHERE id_hash = ? AND realm_id = ? AND expires_at > ?`, HashToken(token), realmID, time.Now().Unix()).
		Scan(&sess.IDHash, &sess.RealmID, &sess.UserID, &sess.CSRF, &at, &exp)
	if err != nil {
		return nil, notFound(err)
	}
	sess.AuthTime, sess.ExpiresAt = time.Unix(at, 0), time.Unix(exp, 0)
	return &sess, nil
}

// SessionExists reports whether a session (by hash) is still live.
func (s *Store) SessionExists(ctx context.Context, idHash string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE id_hash = ? AND expires_at > ?`, idHash, time.Now().Unix()).Scan(&n)
	return n > 0, err
}

// SessionExistsBySID reports whether the live session whose ID hash starts
// with sid (the "sid" claim of tokens) still exists.
func (s *Store) SessionExistsBySID(ctx context.Context, sid string) (bool, error) {
	if len(sid) != 32 {
		return false, nil
	}
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE substr(id_hash, 1, 32) = ? AND expires_at > ?`,
		sid, time.Now().Unix()).Scan(&n)
	return n > 0, err
}

// EndSession deletes a session and every token issued under it.
func (s *Store) EndSession(ctx context.Context, idHash string) error {
	for _, q := range []string{
		`DELETE FROM sessions WHERE id_hash = ?`,
		`DELETE FROM refresh_tokens WHERE session_hash = ?`,
		`DELETE FROM auth_codes WHERE session_hash = ?`,
	} {
		if _, err := s.db.ExecContext(ctx, q, idHash); err != nil {
			return err
		}
	}
	return nil
}

// AuthCode is a pending OIDC authorization code grant.
type AuthCode struct {
	ClientPK            int64
	UserID              int64
	SessionHash         string
	RedirectURI         string
	Scope               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	AuthTime            time.Time
	ExpiresAt           time.Time
}

func (s *Store) CreateAuthCode(ctx context.Context, c *AuthCode) (string, error) {
	code := RandomToken(32)
	_, err := s.db.ExecContext(ctx, `INSERT INTO auth_codes (code_hash, client_pk, user_id, session_hash, redirect_uri, scope, nonce,
		code_challenge, code_challenge_method, auth_time, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		HashToken(code), c.ClientPK, c.UserID, c.SessionHash, c.RedirectURI, c.Scope, c.Nonce, c.CodeChallenge,
		c.CodeChallengeMethod, c.AuthTime.Unix(), c.ExpiresAt.Unix())
	return code, err
}

// ConsumeAuthCode deletes and returns a code issued to clientPK, so it can be
// redeemed only once. A code presented by another client is left alone, so
// it cannot be used to destroy someone else's code.
func (s *Store) ConsumeAuthCode(ctx context.Context, code string, clientPK int64) (*AuthCode, error) {
	var c AuthCode
	var at, exp int64
	err := s.db.QueryRowContext(ctx, `DELETE FROM auth_codes WHERE code_hash = ? AND client_pk = ? RETURNING client_pk, user_id, session_hash,
		redirect_uri, scope, nonce, code_challenge, code_challenge_method, auth_time, expires_at`, HashToken(code), clientPK).
		Scan(&c.ClientPK, &c.UserID, &c.SessionHash, &c.RedirectURI, &c.Scope, &c.Nonce, &c.CodeChallenge, &c.CodeChallengeMethod, &at, &exp)
	if err != nil {
		return nil, notFound(err)
	}
	c.AuthTime, c.ExpiresAt = time.Unix(at, 0), time.Unix(exp, 0)
	if time.Now().After(c.ExpiresAt) {
		return nil, ErrNotFound
	}
	return &c, nil
}

// RefreshToken is a long-lived OIDC grant tied to a browser session.
type RefreshToken struct {
	ClientPK    int64
	UserID      int64
	SessionHash string
	Scope       string
	Nonce       string
	AuthTime    time.Time
	ExpiresAt   time.Time
}

func (s *Store) CreateRefreshToken(ctx context.Context, t *RefreshToken) (string, error) {
	tok := RandomToken(32)
	_, err := s.db.ExecContext(ctx, `INSERT INTO refresh_tokens (token_hash, client_pk, user_id, session_hash, scope, nonce, auth_time, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, HashToken(tok), t.ClientPK, t.UserID, t.SessionHash, t.Scope, t.Nonce, t.AuthTime.Unix(), t.ExpiresAt.Unix())
	return tok, err
}

// ConsumeRefreshToken deletes and returns a refresh token issued to clientPK
// (tokens rotate on use). Another client's token is left alone.
func (s *Store) ConsumeRefreshToken(ctx context.Context, tok string, clientPK int64) (*RefreshToken, error) {
	var t RefreshToken
	var at, exp int64
	err := s.db.QueryRowContext(ctx, `DELETE FROM refresh_tokens WHERE token_hash = ? AND client_pk = ? RETURNING client_pk, user_id, session_hash,
		scope, nonce, auth_time, expires_at`, HashToken(tok), clientPK).
		Scan(&t.ClientPK, &t.UserID, &t.SessionHash, &t.Scope, &t.Nonce, &at, &exp)
	if err != nil {
		return nil, notFound(err)
	}
	t.AuthTime, t.ExpiresAt = time.Unix(at, 0), time.Unix(exp, 0)
	if time.Now().After(t.ExpiresAt) {
		return nil, ErrNotFound
	}
	return &t, nil
}

// RevokeRefreshToken deletes a refresh token if it belongs to clientPK.
func (s *Store) RevokeRefreshToken(ctx context.Context, tok string, clientPK int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM refresh_tokens WHERE token_hash = ? AND client_pk = ?`, HashToken(tok), clientPK)
	return err
}
