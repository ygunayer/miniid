package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/selgesel/miniid/internal/config"
)

// Request and response bodies of the management API (see internal/server/management.go).

type realmDTO struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	LoginWith   string `json:"login_with,omitempty"`
	Issuer      string `json:"issuer,omitempty"`
}

type clientDTO struct {
	ClientID               string    `json:"client_id"`
	Protocol               string    `json:"protocol"`
	Name                   string    `json:"name"`
	Public                 bool      `json:"public"`
	RedirectURIs           []string  `json:"redirect_uris"`
	PostLogoutRedirectURIs []string  `json:"post_logout_redirect_uris"`
	SAMLMetadata           string    `json:"saml_metadata,omitempty"`
	SAMLNameID             string    `json:"saml_nameid,omitempty"`
	SAMLAttributes         *[]string `json:"saml_attributes,omitempty"`
	Secret                 string    `json:"secret,omitempty"`
}

type userDTO struct {
	Username      string   `json:"username"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	FirstName     string   `json:"first_name"`
	LastName      string   `json:"last_name"`
	Groups        []string `json:"groups"`
	Disabled      bool     `json:"disabled"`
	IsAdmin       bool     `json:"is_admin"`
	Password      string   `json:"password,omitempty"`
}

// api is the CLI's client for the management API of a running server.
type api struct {
	base string
	key  string
	http *http.Client
}

func newAPI() (*api, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	if cfg.ManagementAPIKey == "" {
		return nil, errors.New("MINIID_MANAGEMENT_API_KEY is not set (in the environment or .env); the CLI needs it to reach the server")
	}
	return &api{base: cfg.ManagementURL(), key: cfg.ManagementAPIKey, http: &http.Client{Timeout: 30 * time.Second}}, nil
}

// seg escapes one path segment (client IDs may be URLs).
func seg(s string) string { return url.PathEscape(s) }

func (a *api) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, a.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.key)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach the miniid management API at %s: is `miniid serve` running with the same MINIID_MANAGEMENT_PORT? (%v)", a.base, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&e)
		if resp.StatusCode == http.StatusUnauthorized {
			return errors.New("the server rejected the API key: MINIID_MANAGEMENT_API_KEY differs from the server's")
		}
		if e.Error == "" {
			e.Error = resp.Status
		}
		return errors.New(e.Error)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}
