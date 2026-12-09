# Endpoints and protocol support

All URLs below are on the HTTP port, under `MINIID_PUBLIC_URL` (here `https://id.example.com`), for a realm named `homelab`. They follow Keycloak's layout, so apps with a "Keycloak" preset usually work.

## Pages

| Page | URL |
|---|---|
| Sign in | `/realms/homelab/login` |
| Account (change password, sign out) | `/realms/homelab/account` |
| Sign out | `/realms/homelab/logout` |
| Admin pages, for [realm administrators](../guides/admin-pages.md) | `/realms/homelab/admin` |

## OpenID Connect

| Endpoint | URL |
|---|---|
| Issuer | `https://id.example.com/realms/homelab` |
| Discovery | `/realms/homelab/.well-known/openid-configuration` |
| Authorization | `/realms/homelab/protocol/openid-connect/auth` |
| Token | `/realms/homelab/protocol/openid-connect/token` |
| Userinfo | `/realms/homelab/protocol/openid-connect/userinfo` |
| JWKS | `/realms/homelab/protocol/openid-connect/certs` |
| Revocation | `/realms/homelab/protocol/openid-connect/revoke` |
| End session (logout) | `/realms/homelab/protocol/openid-connect/logout` |

Supported:

- Authorization code flow, with PKCE (`S256` only). Public clients must use PKCE.
- Client authentication: `client_secret_basic`, `client_secret_post`, or `none` for public clients.
- Refresh tokens, rotated on every use and tied to the sign-in session: signing out revokes them.
- ID and access tokens are RS256 JWTs signed with the realm's key, published at the JWKS endpoint.
- Scopes and claims: `openid` (`sub`), `profile` (`preferred_username`, `name`, `given_name`, `family_name`), `email` (`email`, `email_verified`; verified addresses only), `groups` (`groups`), `offline_access`.
- `userinfo`, token revocation (RFC 7009), RP-initiated logout (`id_token_hint`, `client_id`, `post_logout_redirect_uri`, `state`).
- `prompt=none` and `prompt=login`, `max_age`, `login_hint`, and the `iss` authorization response parameter (RFC 9207).

Not supported: implicit and hybrid flows, client credentials, dynamic client registration, consent screens, request objects.

## SAML 2.0

| Endpoint | URL |
|---|---|
| IdP metadata (also the IdP entity ID) | `/realms/homelab/protocol/saml/descriptor` |
| Single sign-on, HTTP-Redirect and HTTP-POST bindings | `/realms/homelab/protocol/saml` |

Supported:

- SP-initiated sign-in; responses are sent to the SP's ACS URL with the HTTP-POST binding.
- Responses signed with the realm's key, valid for 2 minutes.
- Signed AuthnRequests are verified against the certificate in the SP's metadata; SHA-1 signatures are refused, and replays are refused.
- NameID formats: email address, unspecified (username), and persistent (pairwise per SP).
- Attribute groups per SP: `username` (`username`, `uid`), `email` (`email`, `mail`, `eduPersonPrincipalName`), `name` (`cn`, `givenName`, `sn`), `groups` (`groups`).

Not supported yet: single logout and the artifact binding.
