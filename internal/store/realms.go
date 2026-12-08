package store

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type Realm struct {
	ID              int64
	Name            string
	DisplayName     string
	LogoURL         string
	CustomCSS       string
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
	SessionTTL      time.Duration
	// LoginWith is what the login form accepts: LoginUsername, LoginEmail
	// or LoginUsernameOrEmail.
	LoginWith string
	// PairwiseSecret keys per-service-provider subject identifiers, so
	// different SAML SPs cannot correlate one user by NameID.
	PairwiseSecret string
	CreatedAt      time.Time
}

// Login identifier modes of a realm.
const (
	LoginUsername        = "username"
	LoginEmail           = "email"
	LoginUsernameOrEmail = "username_or_email"
)

// ValidLoginWith reports whether v is a login mode.
func ValidLoginWith(v string) bool {
	return v == LoginUsername || v == LoginEmail || v == LoginUsernameOrEmail
}

// LoginLabel is the label of the login form's identifier field.
func (r *Realm) LoginLabel() string {
	switch r.LoginWith {
	case LoginEmail:
		return "Email"
	case LoginUsername:
		return "Username"
	}
	return "Username or email"
}

// Title is the name shown on the login page.
func (r *Realm) Title() string {
	if r.DisplayName != "" {
		return r.DisplayName
	}
	return r.Name
}

var realmNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ValidRealmName reports whether name is usable in URLs and cookie names.
func ValidRealmName(name string) bool { return realmNameRe.MatchString(name) }

const realmCols = `id, name, display_name, logo_url, custom_css, access_token_ttl, refresh_token_ttl, session_ttl, login_with, pairwise_secret, created_at`

func scanRealm(row interface{ Scan(...any) error }) (*Realm, error) {
	var r Realm
	var at, rt, st, created int64
	if err := row.Scan(&r.ID, &r.Name, &r.DisplayName, &r.LogoURL, &r.CustomCSS, &at, &rt, &st, &r.LoginWith, &r.PairwiseSecret, &created); err != nil {
		return nil, notFound(err)
	}
	r.AccessTokenTTL = time.Duration(at) * time.Second
	r.RefreshTokenTTL = time.Duration(rt) * time.Second
	r.SessionTTL = time.Duration(st) * time.Second
	r.CreatedAt = time.Unix(created, 0)
	return &r, nil
}

func (s *Store) RealmByName(ctx context.Context, name string) (*Realm, error) {
	return scanRealm(s.db.QueryRowContext(ctx, `SELECT `+realmCols+` FROM realms WHERE name = ?`, name))
}

func (s *Store) ListRealms(ctx context.Context) ([]*Realm, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+realmCols+` FROM realms ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Realm
	for rows.Next() {
		r, err := scanRealm(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateRealm creates a realm along with its first signing key.
func (s *Store) CreateRealm(ctx context.Context, name, displayName string) (*Realm, error) {
	if !ValidRealmName(name) {
		return nil, fmt.Errorf("invalid realm name %q: use lowercase letters, digits, '-' and '_'", name)
	}
	key, err := newSigningKey(name)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO realms (name, display_name, pairwise_secret, created_at) VALUES (?, ?, ?, ?)`,
		name, displayName, RandomToken(32), time.Now().Unix())
	if isUnique(err) {
		return nil, ErrConflict
	} else if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	if err := s.insertKey(ctx, tx, id, key); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.RealmByName(ctx, name)
}

// Upper bounds for realm lifetimes.
const (
	MaxAccessTokenLifetime = 24 * time.Hour
	MaxLifetime            = 365 * 24 * time.Hour
)

func (s *Store) UpdateRealm(ctx context.Context, r *Realm) error {
	if r.AccessTokenTTL < time.Minute || r.RefreshTokenTTL < time.Minute || r.SessionTTL < time.Minute {
		return errors.New("token and session lifetimes must be at least one minute")
	}
	if r.AccessTokenTTL > MaxAccessTokenLifetime {
		return fmt.Errorf("the access token lifetime must be at most %s: access tokens cannot be revoked", MaxAccessTokenLifetime)
	}
	if r.RefreshTokenTTL > MaxLifetime || r.SessionTTL > MaxLifetime {
		return errors.New("refresh token and session lifetimes must be at most 365 days")
	}
	if !ValidLoginWith(r.LoginWith) {
		return fmt.Errorf("login mode must be %s, %s or %s", LoginUsername, LoginEmail, LoginUsernameOrEmail)
	}
	if err := validateBranding(r.LogoURL, r.CustomCSS); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE realms SET display_name = ?, logo_url = ?, custom_css = ?,
		access_token_ttl = ?, refresh_token_ttl = ?, session_ttl = ?, login_with = ? WHERE id = ?`,
		r.DisplayName, r.LogoURL, r.CustomCSS,
		int64(r.AccessTokenTTL/time.Second), int64(r.RefreshTokenTTL/time.Second), int64(r.SessionTTL/time.Second), r.LoginWith, r.ID)
	return err
}

func (s *Store) DeleteRealm(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM realms WHERE name = ?`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SigningKey is a realm's RSA key with a self-signed certificate (the
// certificate is what SAML metadata publishes).
type SigningKey struct {
	KID         string
	Private     *rsa.PrivateKey
	Certificate *x509.Certificate
	Active      bool
	CreatedAt   time.Time
}

func newSigningKey(realm string) (*SigningKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "miniid realm " + realm},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &SigningKey{KID: RandomToken(12), Private: priv, Certificate: cert, Active: true, CreatedAt: now}, nil
}

func (s *Store) insertKey(ctx context.Context, tx *sql.Tx, realmID int64, k *SigningKey) error {
	privDER := x509.MarshalPKCS1PrivateKey(k.Private)
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: privDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k.Certificate.Raw})
	_, err := tx.ExecContext(ctx, `INSERT INTO signing_keys (realm_id, kid, private_key_pem, certificate_pem, active, created_at)
		VALUES (?, ?, ?, ?, 1, ?)`, realmID, k.KID, s.keys.seal(privPEM, realmID, k.KID), string(certPEM), k.CreatedAt.Unix())
	return err
}

// SigningKeys returns all keys of a realm, newest first. Inactive keys are
// still published (JWKS) so tokens signed before a rotation keep verifying.
func (s *Store) SigningKeys(ctx context.Context, realmID int64) ([]*SigningKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kid, private_key_pem, certificate_pem, active, created_at
		FROM signing_keys WHERE realm_id = ? ORDER BY id DESC`, realmID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*SigningKey
	for rows.Next() {
		var k SigningKey
		var privPEM, certPEM string
		var active int
		var created int64
		if err := rows.Scan(&k.KID, &privPEM, &certPEM, &active, &created); err != nil {
			return nil, err
		}
		plain, err := s.keys.open(privPEM, realmID, k.KID)
		if err != nil {
			return nil, err
		}
		pb, _ := pem.Decode(plain)
		cb, _ := pem.Decode([]byte(certPEM))
		if pb == nil || cb == nil {
			return nil, fmt.Errorf("signing key %s: bad PEM", k.KID)
		}
		if k.Private, err = x509.ParsePKCS1PrivateKey(pb.Bytes); err != nil {
			return nil, err
		}
		if k.Certificate, err = x509.ParseCertificate(cb.Bytes); err != nil {
			return nil, err
		}
		k.Active = active == 1
		k.CreatedAt = time.Unix(created, 0)
		out = append(out, &k)
	}
	return out, rows.Err()
}

// RotateSigningKey makes a new key active and keeps only the most recent
// previous key (inactive) for verification of tokens it already signed.
func (s *Store) RotateSigningKey(ctx context.Context, realm *Realm) error {
	k, err := newSigningKey(realm.Name)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM signing_keys WHERE realm_id = ? AND active = 0`, realm.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE signing_keys SET active = 0 WHERE realm_id = ?`, realm.ID); err != nil {
		return err
	}
	if err := s.insertKey(ctx, tx, realm.ID, k); err != nil {
		return err
	}
	return tx.Commit()
}

// MaxCustomCSS caps a realm's custom CSS.
const MaxCustomCSS = 64 << 10

// validateBranding checks a realm's logo URL and custom CSS. The CSS goes
// into a <style> element of the login pages, so it must not be able to close
// it; the logo must be an http(s) URL.
func validateBranding(logo, css string) error {
	if logo != "" {
		u, err := url.Parse(logo)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(logo) > 2048 {
			return errors.New("the logo URL must be an absolute http or https URL")
		}
	}
	if len(css) > MaxCustomCSS {
		return fmt.Errorf("custom CSS must be at most %d KB", MaxCustomCSS>>10)
	}
	if strings.Contains(strings.ToLower(css), "</style") {
		return errors.New("custom CSS must not contain </style>")
	}
	return nil
}
