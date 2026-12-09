# Architecture

miniid is one Go binary with no external services. One SQLite file holds all state; everything else (pages, stylesheet, script) is embedded in the binary.

```
                 browsers and apps                            you, on the server
                        │                                            │
                        ▼                                            ▼
            ┌───────────────────────┐                     ┌─────────────────────┐
            │ reverse proxy (HTTPS) │                     │     miniid CLI      │
            └───────────┬───────────┘                     └──────────┬──────────┘
                        │ HTTP :8080                                 │ JSON + API key
                        ▼                                            ▼ 127.0.0.1:8081
  ┌──────────────────────────────────────────────────────────────────────────────┐
  │ miniid serve                                                                 │
  │  HTTP listener                               management listener             │
  │  · sign-in, account, logout pages            · /api: realms, clients, users  │
  │  · admin pages (realm administrators)        · /healthz                      │
  │  · OIDC and SAML endpoints                                                   │
  │                          ▼                       ▼                           │
  │                      store: SQLite (WAL), signing keys encrypted             │
  └──────────────────────────────────────────────────────────────────────────────┘
```

## Two listeners

- The **HTTP listener** (`MINIID_HTTP_HOST:MINIID_HTTP_PORT`) serves everything people and apps use. It is the only port to expose, behind a reverse proxy that terminates HTTPS.
- The **management listener** (`127.0.0.1:MINIID_MANAGEMENT_PORT`) serves the JSON API for the CLI and the health check. It is bound to loopback and needs the API key, so only someone on the server can manage realms, and the HTTP port never exposes realm creation.

Realm administrators manage their own realm through the admin pages on the HTTP port, with their normal sign-in session; they never see the management API.

## Realms

A realm is the unit of isolation: its own users, clients, signing key, sign-in page, sessions and settings. URLs carry the realm name (`/realms/<realm>/...`), Keycloak style. A session in one realm means nothing in another, and a realm's administrators can only reach that realm.

## Requests

Every request passes through the same layers, outermost first:

1. **Access log**: one line per request, with the reason for any refusal (see [Logs](guides/operations.md#logs)).
2. **Security headers** on every response: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`. Pages add a Content Security Policy with a fresh nonce when they are rendered.
3. **Routing** with Go's standard `http.ServeMux` patterns, then a realm lookup.
4. **Handlers**: sign-in and sessions (`login.go`), OIDC (`oidc.go`), SAML (`saml.go`, built on crewjam/saml), admin pages (`admin.go`), management API (`management.go`).

Pages are rendered on the server with templ. The only script is a small one for the admin pages' forms, served from the binary.

## Storage

The `store` package owns the SQLite database (pure-Go driver, WAL mode, `secure_delete`). Its tables:

| Table | Holds |
|---|---|
| `realms` | Settings, branding and lifetimes |
| `signing_keys` | Each realm's RSA keys, the private half encrypted with AES-256-GCM under `MINIID_ENCRYPTION_KEY` |
| `clients` | OIDC and SAML clients; secrets as SHA-256 hashes |
| `users` | Profiles, Argon2id password hashes, groups, flags |
| `sessions` | Sign-in sessions, by hashed ID |
| `auth_codes` | Short-lived OIDC authorization codes, hashed |
| `refresh_tokens` | Refresh tokens, hashed and tied to a session |

Schema changes are applied at startup: missing tables and columns are added, and retired columns dropped.

Short-lived state that need not survive a restart, such as sign-in rate-limit counters and the SAML replay cache, is kept in memory.

## Code layout

| Path | |
|---|---|
| `cmd/miniid` | The binary: `serve`, the CLI commands and `generate` |
| `internal/config` | Environment and `.env` loading and validation |
| `internal/store` | SQLite storage, schema and migrations, key encryption |
| `internal/password` | Argon2id hashing with bounded parallelism |
| `internal/server` | HTTP handlers, OIDC, SAML, admin pages, management API, logging, rate limiting |
| `internal/ui/views` | The pages, as templ components |
| `internal/ui/components` | shadcn-templ UI components |
| `internal/ui/assets` | Stylesheet source and the admin script, embedded in the binary |
| `tools/tailwind` | Downloads and runs the pinned Tailwind CLI for `go generate` |

For building and testing, see [Development](development.md). For the security model, see [Security](security.md).
