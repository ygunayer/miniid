# Security

How miniid protects credentials, sessions and keys, and what is left to you.

## What you are responsible for

- **HTTPS.** Put miniid behind a reverse proxy that terminates HTTPS, and set `MINIID_PUBLIC_URL` to the `https` address. Session cookies are only marked `Secure` and `__Host-` prefixed under an `https` URL.
- **The encryption key and the database.** Together they can sign tokens for every realm. Keep them private, and back them up together (see [Backups](guides/operations.md#backups)).
- **The management port.** It is bound to `127.0.0.1`; anyone with a shell on the server and the API key can manage every realm. Don't forward it.
- **`MINIID_TRUST_PROXY`.** Enable it only when exactly one proxy sits in front of miniid and miniid cannot be reached around it; otherwise visitors can forge their IP address and dodge rate limits.

## Passwords and sign-in

- Passwords are hashed with Argon2id (64 MiB per hash). Hashing runs a bounded number of times in parallel; extra sign-in attempts wait instead of exhausting memory. Passwords are limited to 1024 bytes.
- Sign-in attempts are rate-limited: 10 per account or typed identifier and 50 per client IP within 15 minutes. IPv6 clients are counted per /64 network. Attempts are counted before the password is checked, so parallel requests cannot exceed the limits.
- A locked account gets the same error as a wrong password, so lockouts do not reveal which usernames and emails exist. The account page's current-password check shares the account's budget.
- Email sign-in matches verified addresses only.

## Sessions and tokens

- Session IDs, authorization codes, refresh tokens and client secrets are stored only as SHA-256 hashes.
- Under an `https` public URL, cookies use the `__Host-` prefix, so other subdomains cannot plant or overwrite them.
- Disabling a user, changing their password, or **Sign out everywhere** ends their sessions and revokes their refresh tokens. The userinfo endpoint then refuses their access tokens. Apps that validate access tokens on their own accept them until they expire: 5 minutes by default, at most 24 hours.
- Refresh tokens are rotated on every use and tied to the session that issued them.
- Authorization codes and refresh tokens are bound to their client: another client presenting one gets an error and cannot invalidate it.
- RP-initiated logout skips the confirmation page only for an `id_token_hint` issued for the current session and user, so other sites cannot sign users out.

## Keys and data at rest

- Each realm's private signing keys are encrypted in the database with `MINIID_ENCRYPTION_KEY` (AES-256-GCM). A copy of the database alone cannot forge tokens.
- The database is created readable by its owner only (`0600`; SQLite gives its `-wal` and `-shm` files the same mode). An existing database keeps its permissions: check them with `ls -l`.
- Deleted data is overwritten (SQLite `secure_delete`).

## Pages

- Every page has a Content Security Policy allowing scripts only from miniid itself or inline with a fresh per-response nonce, so injected markup cannot run scripts. Everything rendered is HTML-escaped by templ.
- A realm's custom CSS is applied only with the page's nonce, may not contain `</style>`, and is limited to 64 KB. Stylesheets and fonts load from miniid only; only images may come from elsewhere.
- Pages cannot be framed (`frame-ancestors 'none'`, `X-Frame-Options: DENY`) and send no referrer.
- Forms carry CSRF tokens. The admin pages also need a sign-in from the last hour, and keep administrators from locking themselves out (see [Guard rails](guides/admin-pages.md#guard-rails)).

## SAML

- SHA-1 signatures are refused, and a signed request is answered only once.
- Each service provider gets only the attribute groups configured for it, and email attributes only for verified addresses. The persistent NameID differs per SP, so SPs cannot correlate users.
- SP metadata is capped at 256 KB, and the auto-submit page that posts responses has its own strict CSP.

## Logging

Query strings, passwords and secrets are never logged. Refused requests are logged with their reason, and admin page changes with the administrator who made them.

## Reporting a vulnerability

Please report security issues privately through GitHub's [private vulnerability reporting](https://github.com/ygunayer/miniid/security/advisories/new) rather than in a public issue.
