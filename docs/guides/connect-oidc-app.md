# Connecting an app with OpenID Connect

Most self-hosted apps that offer "SSO", "OAuth", "OpenID Connect" or "Keycloak" sign-in work with miniid. This guide connects one, then walks through [Grafana](#example-grafana) as a complete example.

You need a realm, and a user to sign in with (see [Getting started](../getting-started.md)). The examples use the realm `homelab` and miniid at `https://id.example.com`.

## 1. Find the app's redirect URI

The app's documentation names its **redirect URI** (also called callback URL or redirect URL): the address miniid sends users back to after they sign in. It usually looks like `https://app.example.com/<some path>/callback`. Some apps show it on their own SSO settings page.

miniid compares it character for character: scheme, host, port, path and trailing slash must all match what the app sends.

## 2. Create the client

**In the browser:** open the admin pages, **Clients → New client**, keep **OpenID Connect**, enter a display name and the redirect URI, and create it. The client ID is filled in from the name; change it if the app dictates one. See [Managing a realm](admin-pages.md#clients) for every field.

**With the CLI:**

```sh
miniid client create --realm homelab --client-id grafana --name "Grafana" \
  --redirect-uri https://grafana.example.com/login/generic_oauth
```

Either way, miniid shows the **client secret once**. Copy it now; if you lose it, rotate it (`miniid client rotate-secret --realm homelab grafana`) and update the app.

**Confidential or public?** Self-hosted web apps keep the secret on their server: leave the client confidential (the default). Apps with no server side, such as single-page apps and mobile or desktop apps, cannot keep a secret: make them **public** (`--public`, or the checkbox). Public clients get no secret and must use PKCE.

## 3. Configure the app

Apps name these settings differently. Here is what each usually corresponds to:

| The app asks for | Give it |
|---|---|
| Issuer, issuer URL, OpenID Connect URL, provider URL | `https://id.example.com/realms/homelab` |
| Discovery URL, well-known URL, configuration URL | `https://id.example.com/realms/homelab/.well-known/openid-configuration` |
| Client ID | The client ID from step 2 |
| Client secret | The secret from step 2 (leave empty for a public client) |
| Scopes | `openid profile email`, plus `groups` if the app maps groups to roles |
| Username claim / attribute | `preferred_username` |
| Groups claim / roles claim | `groups` |
| "Keycloak" preset, realm | Pick it: miniid's URLs follow Keycloak's layout. The realm is `homelab` |

If the app wants the endpoints one by one instead of discovering them:

| Endpoint | URL |
|---|---|
| Authorization | `https://id.example.com/realms/homelab/protocol/openid-connect/auth` |
| Token | `https://id.example.com/realms/homelab/protocol/openid-connect/token` |
| Userinfo | `https://id.example.com/realms/homelab/protocol/openid-connect/userinfo` |
| JWKS (signing keys) | `https://id.example.com/realms/homelab/protocol/openid-connect/certs` |
| Logout | `https://id.example.com/realms/homelab/protocol/openid-connect/logout` |

## 4. Try it

Sign out of the app and choose its SSO button. You should see the realm's sign-in page, and after signing in, land back in the app as that user. If not, see [Troubleshooting](#troubleshooting).

## What the app receives

Claims depend on the scopes the app requests:

| Scope | Claims |
|---|---|
| `openid` | `sub`: a stable, unique user ID. Use it, not the username, to identify users |
| `profile` | `preferred_username`, `name`, `given_name`, `family_name` |
| `email` | `email` and `email_verified`, for verified addresses only |
| `groups` | `groups`: the user's groups as a list |

Access tokens last 5 minutes by default, refresh tokens 30 days, and the sign-in session 7 days; change them in the realm [settings](admin-pages.md#settings). The full list of supported features is in the [endpoints reference](../reference/endpoints.md#openid-connect).

## Example: Grafana

Grafana's generic OAuth support works with miniid and can map groups to Grafana roles.

Create the client. Grafana's redirect URI is its root URL plus `/login/generic_oauth`:

```sh
miniid client create --realm homelab --client-id grafana --name "Grafana" \
  --redirect-uri https://grafana.example.com/login/generic_oauth
```

In `grafana.ini` (or as `GF_AUTH_GENERIC_OAUTH_*` environment variables):

```ini
[server]
root_url = https://grafana.example.com

[auth.generic_oauth]
enabled = true
name = Home Lab
client_id = grafana
client_secret = <the secret miniid printed>
scopes = openid profile email groups
auth_url = https://id.example.com/realms/homelab/protocol/openid-connect/auth
token_url = https://id.example.com/realms/homelab/protocol/openid-connect/token
api_url = https://id.example.com/realms/homelab/protocol/openid-connect/userinfo
use_pkce = true
login_attribute_path = preferred_username
groups_attribute_path = groups
# Members of the "admins" group become Grafana admins; everyone else can view.
role_attribute_path = contains(groups[*], 'admins') && 'Admin' || 'Viewer'
```

Restart Grafana. Its sign-in page now offers **Sign in with Home Lab**. Put users in groups from the [admin pages](admin-pages.md#users) or with `miniid user update --realm homelab alice --groups admins,media`.

## Signing out

Apps that support RP-initiated logout send users to the logout endpoint. To return users to the app afterwards, register its address as a **post-logout redirect URI** on the client (`--post-logout-uri`, or the field in the admin pages); miniid refuses unregistered ones.

When the app passes the user's ID token (`id_token_hint`), miniid signs them out at once. Without it, miniid shows a confirmation page first, so other sites cannot sign users out behind their back.

Signing out ends the miniid session and revokes the refresh tokens issued during it.

## Troubleshooting

miniid shows an error page for requests it refuses, and logs the reason on the same line as the request (look for `level=WARN`). Query strings and secrets are never logged.

| You see | Cause and fix |
|---|---|
| "Unknown client." | The `client_id` the app sends does not exist in this realm, or the request has none. Check the client ID and that the issuer URL names the right realm. Opening the authorization URL by hand without `?client_id=...` also gives this. |
| "The redirect URI is not registered for this client." | The app sent a redirect URI that differs from the registered one. The log line shows what it sent (`redirect_uri`) and what is registered (`registered`); register exactly what it sent, or fix the app's public URL setting (often the cause when it sends `http://` or an internal host name). |
| The app reports `invalid_client` after sign-in | Wrong client secret, or a public client sending one. The log says which: `wrong or missing client secret`, `a public client sent a secret`. |
| The app reports a PKCE error | Public clients must use PKCE with `S256`. Turn PKCE on in the app. |
| "This sign-in request has expired." | The sign-in page was left open too long. Start again from the app. |
| The issuer does not match | The app compares the issuer with the URL it was given. Use `MINIID_PUBLIC_URL` exactly as set, without a trailing slash, followed by `/realms/<realm>`. |

To see what the app should find, open the discovery URL in a browser, or:

```sh
curl https://id.example.com/realms/homelab/.well-known/openid-configuration
```
