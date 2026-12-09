# Management API reference

The management API is what the [CLI](cli.md) uses. It is a JSON API on `127.0.0.1:$MINIID_MANAGEMENT_PORT` (8081 by default), reachable only from the same machine or container. Scripts can use it too.

Every request under `/api` needs the API key:

```sh
curl -H "Authorization: Bearer $MINIID_MANAGEMENT_API_KEY" http://127.0.0.1:8081/api/realms
```

- Request bodies are JSON, at most 1 MiB. Unknown fields are refused, so typos fail loudly.
- `PATCH` changes only the fields given.
- Errors answer with a status and `{"error": "..."}`: 400 for invalid input, 401 for a missing or wrong key, 404 when something does not exist, 409 for a name, client ID, username or email that is taken.
- Path segments are URL-escaped. SAML client IDs are usually URLs, so `https://wiki.example.com/saml/metadata` becomes `https%3A%2F%2Fwiki.example.com%2Fsaml%2Fmetadata`.

## Health

| Request | |
|---|---|
| `GET /healthz` | No key needed. `200 {"status":"ok"}` when the database responds, `503` otherwise |

## Realms

| Request | |
|---|---|
| `GET /api/realms` | List realms |
| `POST /api/realms` | Create a realm: `{"name", "display_name", "login_with"}`. `201` with the realm |
| `GET /api/realms/{realm}` | Get a realm |
| `PATCH /api/realms/{realm}` | Change `display_name`, `login_with`, `logo_url`, `custom_css`, `access_token_ttl`, `refresh_token_ttl`, `session_ttl` |
| `DELETE /api/realms/{realm}` | Delete the realm and everything in it. `204` |
| `POST /api/realms/{realm}/rotate-key` | Make a new signing key active; the previous one stays published. `204` |

A realm:

```json
{
  "name": "homelab",
  "display_name": "Home Lab",
  "login_with": "username_or_email",
  "logo_url": "",
  "custom_css": "",
  "issuer": "https://id.example.com/realms/homelab",
  "access_token_ttl": 300,
  "refresh_token_ttl": 2592000,
  "session_ttl": 604800
}
```

`login_with` is `username`, `email` or `username_or_email`. Lifetimes are in seconds; see [Realm settings](configuration.md#realm-settings) for their limits.

## Clients

| Request | |
|---|---|
| `GET /api/realms/{realm}/clients` | List clients |
| `POST /api/realms/{realm}/clients` | Create a client. `201` with the client, including `secret` for a confidential OIDC client: the only time it is returned |
| `GET /api/realms/{realm}/clients/{client_id}` | Get a client |
| `PATCH /api/realms/{realm}/clients/{client_id}` | Change `name`, `redirect_uris`, `post_logout_redirect_uris`, and for SAML `saml_metadata`, `saml_nameid`, `saml_attributes` |
| `DELETE /api/realms/{realm}/clients/{client_id}` | Delete the client. `204` |
| `POST /api/realms/{realm}/clients/{client_id}/secret` | Rotate the secret. `200` with the client and its new `secret` |

A client:

```json
{
  "client_id": "grafana",
  "protocol": "oidc",
  "name": "Grafana",
  "public": false,
  "redirect_uris": ["https://grafana.example.com/login/generic_oauth"],
  "post_logout_redirect_uris": []
}
```

| Field | |
|---|---|
| `client_id` | Required on create. OIDC client ID, or SAML SP entity ID |
| `protocol` | `oidc` (default) or `saml` |
| `name` | Display name. Required on create; cannot be emptied |
| `public` | OIDC only, on create: no secret, PKCE required |
| `redirect_uris` | OIDC redirect URIs, or SAML ACS URLs |
| `post_logout_redirect_uris` | OIDC only |
| `saml_metadata` | SAML only: the SP's metadata XML |
| `saml_nameid` | SAML only: `email` (default), `username` or `persistent` |
| `saml_attributes` | SAML only: attribute groups to send, from `username`, `email`, `name`, `groups`. Omitted on create means all; `[]` means none |

## Users

| Request | |
|---|---|
| `GET /api/realms/{realm}/users` | List users |
| `POST /api/realms/{realm}/users` | Create a user; `password` is required. `201` with the user |
| `GET /api/realms/{realm}/users/{username}` | Get a user |
| `PATCH /api/realms/{realm}/users/{username}` | Change `email`, `email_verified`, `first_name`, `last_name`, `groups`, `disabled`, `is_admin` |
| `DELETE /api/realms/{realm}/users/{username}` | Delete the user, their sessions and tokens. `204` |
| `PUT /api/realms/{realm}/users/{username}/password` | Set the password: `{"password": "..."}`. Ends the user's sessions. `204` |
| `POST /api/realms/{realm}/users/{username}/logout` | End the user's sessions and revoke their refresh tokens. `204` |

A user:

```json
{
  "sub": "5d0f3c1e-…",
  "username": "alice",
  "email": "alice@example.com",
  "email_verified": true,
  "first_name": "Alice",
  "last_name": "Chen",
  "groups": ["admins", "media"],
  "disabled": false,
  "is_admin": false
}
```

`sub` is assigned by miniid and never changes; it is the `sub` claim apps receive. `password` is accepted on create only and never returned. `is_admin` makes the user an administrator of the realm's [admin pages](../guides/admin-pages.md).
