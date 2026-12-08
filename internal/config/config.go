// Package config reads miniid's settings from the environment, after
// loading a .env file if one exists. Variables already set in the real
// environment take precedence over the file.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	DBPath     string   // MINIID_DB_PATH
	HTTPHost   string   // MINIID_HTTP_HOST
	HTTPPort   int      // MINIID_HTTP_PORT
	PublicURL  *url.URL // MINIID_PUBLIC_URL
	TrustProxy bool     // MINIID_TRUST_PROXY

	ManagementPort   int    // MINIID_MANAGEMENT_PORT (listens on 127.0.0.1 only)
	ManagementAPIKey string // MINIID_MANAGEMENT_API_KEY (or _FILE)

	EncryptionKey string // MINIID_ENCRYPTION_KEY (or _FILE): encrypts signing keys at rest
}

// MinEncryptionKeyLen is the shortest MINIID_ENCRYPTION_KEY accepted.
const MinEncryptionKeyLen = 32

// MinAPIKeyLen is the shortest management API key accepted.
const MinAPIKeyLen = 24

// Load reads .env (or the file named by MINIID_ENV_FILE) and then the environment.
func Load() (*Config, error) {
	envFile := os.Getenv("MINIID_ENV_FILE")
	if envFile == "" {
		envFile = ".env"
	}
	if err := loadDotenv(envFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", envFile, err)
	} else if err != nil && os.Getenv("MINIID_ENV_FILE") != "" {
		return nil, fmt.Errorf("read %s: %w", envFile, err)
	}

	c := &Config{
		DBPath:   get("MINIID_DB_PATH", "miniid.db"),
		HTTPHost: get("MINIID_HTTP_HOST", "127.0.0.1"),
	}
	var err error
	for _, sv := range []struct {
		name string
		dst  *string
		trim bool
	}{
		{"MINIID_MANAGEMENT_API_KEY", &c.ManagementAPIKey, true},
		{"MINIID_ENCRYPTION_KEY", &c.EncryptionKey, true},
	} {
		if *sv.dst, err = secret(sv.name, sv.trim); err != nil {
			return nil, err
		}
	}
	if c.HTTPPort, err = port("MINIID_HTTP_PORT", 8080); err != nil {
		return nil, err
	}
	if c.ManagementPort, err = port("MINIID_MANAGEMENT_PORT", 8081); err != nil {
		return nil, err
	}
	if c.HTTPPort == c.ManagementPort {
		return nil, errors.New("MINIID_HTTP_PORT and MINIID_MANAGEMENT_PORT must differ")
	}
	if strings.ContainsAny(c.HTTPHost, " 	/[]") {
		return nil, fmt.Errorf("MINIID_HTTP_HOST must be an IP address or hostname (no brackets or port), got %q", c.HTTPHost)
	}
	if c.TrustProxy, err = boolean("MINIID_TRUST_PROXY", false); err != nil {
		return nil, err
	}
	public := get("MINIID_PUBLIC_URL", fmt.Sprintf("http://localhost:%d", c.HTTPPort))
	pu, err := url.Parse(strings.TrimRight(public, "/"))
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" || pu.RawQuery != "" || pu.Fragment != "" ||
		pu.User != nil || pu.Opaque != "" {
		// Not echoing the value: it might carry credentials.
		return nil, errors.New("MINIID_PUBLIC_URL must be an absolute http(s) URL without credentials, query or fragment")
	}
	c.PublicURL = pu
	return c, nil
}

// ValidateServe checks the settings the server cannot start without. The
// CLI loads the same configuration but only needs the API key, so these
// checks are separate from Load.
func (c *Config) ValidateServe() error {
	var errs []error
	for _, req := range []struct{ name, value string }{
		{"MINIID_MANAGEMENT_API_KEY", c.ManagementAPIKey},
		{"MINIID_ENCRYPTION_KEY", c.EncryptionKey},
	} {
		if req.value == "" {
			errs = append(errs, fmt.Errorf("%s is required", req.name))
		}
	}
	if c.ManagementAPIKey != "" && len(c.ManagementAPIKey) < MinAPIKeyLen {
		errs = append(errs, fmt.Errorf("MINIID_MANAGEMENT_API_KEY must be at least %d characters", MinAPIKeyLen))
	}
	if c.EncryptionKey != "" && len(c.EncryptionKey) < MinEncryptionKeyLen {
		errs = append(errs, fmt.Errorf("MINIID_ENCRYPTION_KEY must be at least %d characters", MinEncryptionKeyLen))
	}
	if c.EncryptionKey != "" && c.EncryptionKey == c.ManagementAPIKey {
		errs = append(errs, errors.New("MINIID_ENCRYPTION_KEY must differ from MINIID_MANAGEMENT_API_KEY"))
	}
	return errors.Join(errs...)
}

// HTTPAddr is the listen address of the main HTTP server.
func (c *Config) HTTPAddr() string {
	return net.JoinHostPort(c.HTTPHost, strconv.Itoa(c.HTTPPort))
}

// HealthURL is the health check on the management port.
func (c *Config) HealthURL() string {
	return c.ManagementURL() + "/healthz"
}

// ManagementURL is where the CLI reaches the management API.
func (c *Config) ManagementURL() string {
	return fmt.Sprintf("http://127.0.0.1:%d", c.ManagementPort)
}

func get(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func port(key string, def int) (int, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("%s must be a port number, got %q", key, v)
	}
	return n, nil
}

func boolean(key string, def bool) (bool, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s must be true or false, got %q", key, v)
	}
	return b, nil
}

// secret reads a secret from NAME, or from the file named by NAME_FILE (as
// Docker secrets provide), not both. A file's trailing newline is dropped;
// trim also strips surrounding whitespace (for keys, not passwords).
func secret(name string, trim bool) (string, error) {
	v := os.Getenv(name)
	path := strings.TrimSpace(os.Getenv(name + "_FILE"))
	if path != "" {
		if v != "" {
			return "", fmt.Errorf("set %s or %s_FILE, not both", name, name)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		v = strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	}
	if trim {
		v = strings.TrimSpace(v)
	}
	return v, nil
}

// RemovedVariables are settings older versions used. Setting them has no
// effect; serve warns about them.
var RemovedVariables = []string{
	"MINIID_MASTER_REALM_NAME", "MINIID_MASTER_REALM_INITIAL_ADMIN_USERNAME",
	"MINIID_MASTER_REALM_INITIAL_ADMIN_PASSWORD", "MINIID_MASTER_REALM_INITIAL_ADMIN_PASSWORD_FILE",
}

// SetRemovedVariables returns the removed settings that are set.
func SetRemovedVariables() []string {
	var out []string
	for _, n := range RemovedVariables {
		if os.Getenv(n) != "" {
			out = append(out, n)
		}
	}
	return out
}
