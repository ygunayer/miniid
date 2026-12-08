package store

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	ProtocolOIDC = "oidc"
	ProtocolSAML = "saml"
)

// SAML NameID sources.
const (
	NameIDEmail      = "email"      // emailAddress format, the user's email
	NameIDUsername   = "username"   // unspecified format, the username
	NameIDPersistent = "persistent" // persistent format, the user's stable sub
)

type Client struct {
	ID       int64
	RealmID  int64
	ClientID string // OIDC client_id, or the SAML service provider entity ID
	Protocol string
	Name     string
	// SecretHash is empty for public OIDC clients (and all SAML clients).
	SecretHash string
	// RedirectURIs are OIDC redirect URIs, or SAML assertion consumer service URLs.
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	SAMLMetadata           string
	SAMLNameID             string
	// SAMLAttributes lists the attribute groups released to a SAML SP
	// (SAMLAttr* values). Empty releases none; nil on create means all.
	SAMLAttributes []string
	CreatedAt      time.Time
}

// SAML attribute groups a client can be given.
const (
	SAMLAttrUsername = "username" // username, uid
	SAMLAttrEmail    = "email"    // email, mail, eduPersonPrincipalName (verified addresses only)
	SAMLAttrName     = "name"     // cn, givenName, sn
	SAMLAttrGroups   = "groups"   // groups, eduPersonAffiliation
)

// AllSAMLAttributes is every attribute group, in display order.
var AllSAMLAttributes = []string{SAMLAttrUsername, SAMLAttrEmail, SAMLAttrName, SAMLAttrGroups}

// MaxSAMLMetadata bounds uploaded SP metadata.
const MaxSAMLMetadata = 256 << 10

// Releases reports whether the client releases attribute group a.
func (c *Client) Releases(a string) bool { return slices.Contains(c.SAMLAttributes, a) }

func (c *Client) Public() bool { return c.SecretHash == "" }

func (c *Client) DisplayName() string {
	if c.Name != "" {
		return c.Name
	}
	return c.ClientID
}

// CheckSecret compares secret against the stored hash in constant time.
func (c *Client) CheckSecret(secret string) bool {
	if c.SecretHash == "" || secret == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(HashToken(secret)), []byte(c.SecretHash)) == 1
}

func (c *Client) HasRedirectURI(u string) bool {
	for _, r := range c.RedirectURIs {
		if r == u {
			return true
		}
	}
	return false
}

func (c *Client) HasPostLogoutRedirectURI(u string) bool {
	for _, r := range c.PostLogoutRedirectURIs {
		if r == u {
			return true
		}
	}
	return false
}

// Validate checks fields that do not need the database.
func (c *Client) Validate() error {
	c.ClientID = strings.TrimSpace(c.ClientID)
	if c.ClientID == "" {
		return errors.New("client ID is required")
	}
	switch c.Protocol {
	case ProtocolOIDC:
		if len(c.RedirectURIs) == 0 {
			return errors.New("an OIDC client needs at least one redirect URI")
		}
	case ProtocolSAML:
		if len(c.RedirectURIs) == 0 && strings.TrimSpace(c.SAMLMetadata) == "" {
			return errors.New("a SAML client needs an ACS URL or SP metadata")
		}
		if len(c.SAMLMetadata) > MaxSAMLMetadata {
			return fmt.Errorf("SP metadata is larger than %d KB", MaxSAMLMetadata>>10)
		}
		if c.SAMLAttributes == nil {
			c.SAMLAttributes = slices.Clone(AllSAMLAttributes)
		}
		var attrs []string
		for _, a := range c.SAMLAttributes {
			if !slices.Contains(AllSAMLAttributes, a) {
				return fmt.Errorf("unknown SAML attribute group %q (use %s)", a, strings.Join(AllSAMLAttributes, ", "))
			}
			if !slices.Contains(attrs, a) {
				attrs = append(attrs, a)
			}
		}
		c.SAMLAttributes = append([]string{}, attrs...)
		switch c.SAMLNameID {
		case NameIDEmail, NameIDUsername, NameIDPersistent:
		case "":
			c.SAMLNameID = NameIDEmail
		default:
			return fmt.Errorf("unknown NameID source %q", c.SAMLNameID)
		}
	default:
		return fmt.Errorf("unknown protocol %q", c.Protocol)
	}
	for _, list := range [][]string{c.RedirectURIs, c.PostLogoutRedirectURIs} {
		for _, u := range list {
			pu, err := url.Parse(u)
			if err != nil || pu.Scheme == "" || pu.Fragment != "" {
				return fmt.Errorf("invalid URI %q: must be absolute and have no fragment", u)
			}
			switch scheme := strings.ToLower(pu.Scheme); {
			case scheme == "http" || scheme == "https":
				if pu.Host == "" || pu.User != nil {
					return fmt.Errorf("invalid URI %q: needs a host and no credentials", u)
				}
			case c.Protocol == ProtocolSAML:
				return fmt.Errorf("invalid URI %q: SAML endpoints must be http or https", u)
			case scheme == "javascript" || scheme == "data" || scheme == "vbscript" || scheme == "file" || scheme == "blob":
				return fmt.Errorf("invalid URI %q: scheme %q is not allowed", u, pu.Scheme)
			}
		}
	}
	return nil
}

const clientCols = `id, realm_id, client_id, protocol, name, secret_hash, redirect_uris, post_logout_redirect_uris, saml_metadata, saml_nameid, saml_attributes, created_at`

func scanClient(row interface{ Scan(...any) error }) (*Client, error) {
	var c Client
	var ru, plu, attrs string
	var created int64
	if err := row.Scan(&c.ID, &c.RealmID, &c.ClientID, &c.Protocol, &c.Name, &c.SecretHash, &ru, &plu, &c.SAMLMetadata, &c.SAMLNameID, &attrs, &created); err != nil {
		return nil, notFound(err)
	}
	c.SAMLAttributes = []string{}
	_ = json.Unmarshal([]byte(attrs), &c.SAMLAttributes)
	_ = json.Unmarshal([]byte(ru), &c.RedirectURIs)
	_ = json.Unmarshal([]byte(plu), &c.PostLogoutRedirectURIs)
	c.CreatedAt = time.Unix(created, 0)
	return &c, nil
}

func jsonList(l []string) string {
	if l == nil {
		l = []string{}
	}
	b, _ := json.Marshal(l)
	return string(b)
}

func (s *Store) ClientByClientID(ctx context.Context, realmID int64, clientID string) (*Client, error) {
	return scanClient(s.db.QueryRowContext(ctx, `SELECT `+clientCols+` FROM clients WHERE realm_id = ? AND client_id = ?`, realmID, clientID))
}

func (s *Store) ClientByID(ctx context.Context, realmID, id int64) (*Client, error) {
	return scanClient(s.db.QueryRowContext(ctx, `SELECT `+clientCols+` FROM clients WHERE realm_id = ? AND id = ?`, realmID, id))
}

func (s *Store) ListClients(ctx context.Context, realmID int64) ([]*Client, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+clientCols+` FROM clients WHERE realm_id = ? ORDER BY client_id`, realmID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CreateClient inserts c. For a confidential OIDC client it generates a
// secret and returns it; this is the only time the plain secret is visible.
func (s *Store) CreateClient(ctx context.Context, c *Client, confidential bool) (secret string, err error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	c.SecretHash = ""
	if confidential && c.Protocol == ProtocolOIDC {
		secret = RandomToken(32)
		c.SecretHash = HashToken(secret)
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO clients (realm_id, client_id, protocol, name, secret_hash, redirect_uris,
		post_logout_redirect_uris, saml_metadata, saml_nameid, saml_attributes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.RealmID, c.ClientID, c.Protocol, c.Name, c.SecretHash, jsonList(c.RedirectURIs), jsonList(c.PostLogoutRedirectURIs),
		c.SAMLMetadata, c.SAMLNameID, jsonList(c.SAMLAttributes), time.Now().Unix())
	if isUnique(err) {
		return "", ErrConflict
	} else if err != nil {
		return "", err
	}
	c.ID, _ = res.LastInsertId()
	return secret, nil
}

// UpdateClient saves editable fields. It does not change the secret.
func (s *Store) UpdateClient(ctx context.Context, c *Client) error {
	if err := c.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE clients SET name = ?, redirect_uris = ?, post_logout_redirect_uris = ?,
		saml_metadata = ?, saml_nameid = ?, saml_attributes = ? WHERE id = ?`,
		c.Name, jsonList(c.RedirectURIs), jsonList(c.PostLogoutRedirectURIs), c.SAMLMetadata, c.SAMLNameID, jsonList(c.SAMLAttributes), c.ID)
	return err
}

// RotateClientSecret sets a new secret (making the client confidential) and returns it.
func (s *Store) RotateClientSecret(ctx context.Context, c *Client) (string, error) {
	if c.Protocol != ProtocolOIDC {
		return "", errors.New("only OIDC clients have secrets")
	}
	secret := RandomToken(32)
	if _, err := s.db.ExecContext(ctx, `UPDATE clients SET secret_hash = ? WHERE id = ?`, HashToken(secret), c.ID); err != nil {
		return "", err
	}
	c.SecretHash = HashToken(secret)
	return secret, nil
}

func (s *Store) DeleteClient(ctx context.Context, realmID, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM clients WHERE realm_id = ? AND id = ?`, realmID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
