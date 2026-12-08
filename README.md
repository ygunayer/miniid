# miniid
miniid is a minimalistic identity provider that aims to serve the authentication needs of your pet projects and home labs.

## Concepts
miniid is like Keycloak but much smaller in scope. It uses a SQLite database and has basic support for the following:
- Multiple realms
- Multiple clients per realm with support for serving OIDC and SAML
- Basic login page customization
- Username or email and password login
- Per-realm administrators who manage their realm in the browser

It is a single Go binary with no external services: one SQLite file holds everything.

## Building

miniid needs only Go (the version in `go.mod`); the same commands work on Linux, macOS and Windows. From the repository root:

```sh
go generate ./...
go build -trimpath ./cmd/miniid
```

1. `go generate ./...` creates the files that are not in the repository: the templ code for the pages, then the stylesheet. Tailwind's standalone CLI is downloaded to `bin/` on first use and checked against its published SHA-256. Rerun it after changing `.templ` files or CSS.
2. `go build` produces `./miniid` (`miniid.exe` on Windows).

Building without generating first fails with `pattern css/output.css: no matching files found`. For Docker, the image build runs both steps itself (see [Docker](#docker)).

## Quick start

```sh
cp .env.example .env       # then set MINIID_PUBLIC_URL
./miniid generate env      # paste the two lines it prints into .env
./miniid serve
```

On Windows, run `.\miniid.exe` instead of `./miniid`.

miniid listens on two ports:

- **HTTP** (`MINIID_HTTP_PORT`, 8080): everything people and apps use: each realm's login, account and logout pages, its [admin pages](#realm-administrators), and the OIDC and SAML endpoints. The pages are server-rendered HTML.
- **Management** (`MINIID_MANAGEMENT_PORT`, 8081, always `127.0.0.1`): the JSON API for the CLI (under `/api`, requires the API key) and the health check (`/healthz`, open).

miniid starts with no realms. Create one and its first administrator with the CLI; the administrator then manages the realm in the browser:

```sh
./miniid realm create homelab --display-name "Home Lab"
./miniid user create --realm homelab --username admin --admin
# then open https://id.example.com/realms/homelab/admin
```

## Docker

[compose.yaml](compose.yaml) runs miniid from the bundled [Dockerfile](Dockerfile) (a static binary on distroless, running as a non-root user) with the database in a named volume:

```sh
cp .env.example .env       # set MINIID_PUBLIC_URL; leave the secrets empty
docker compose build
mkdir -m 700 secrets
docker run --rm miniid:local generate api-key > secrets/management_api_key
docker run --rm miniid:local generate encryption-key > secrets/encryption_key
chmod 644 secrets/*        # readable by the container user; the 700 directory keeps other host users out
docker compose up -d
docker compose exec miniid miniid realm create homelab
docker compose exec -it miniid miniid user create --realm homelab --username admin --admin
```

- The two secrets are passed as Docker secrets (`*_FILE` variables), so they do not appear in `docker inspect`. Don't also set them in `.env`: setting both a variable and its `_FILE` is an error. Back up `secrets/encryption_key` with the database.
- The container runs with a read-only root filesystem, no Linux capabilities, `no-new-privileges`, and process and memory limits. Only the `/data` volume is writable.
- The base images in the Dockerfile are pinned by digest. To update them, run `docker buildx imagetools inspect <image:tag>` and replace the digests.

- miniid is published on `127.0.0.1:8080`, for a reverse proxy on the same host that terminates HTTPS for `MINIID_PUBLIC_URL`. To reach it from other machines, change the `ports` entry.
- Inside the container it listens on `0.0.0.0`; the compose file fixes `MINIID_HTTP_HOST`, `MINIID_HTTP_PORT` and `MINIID_DB_PATH` for the container layout, so those values in `.env` are ignored there.
- The management API is not published. Run CLI commands with `docker compose exec miniid miniid ...`; to pipe a password in, add `-T`: `echo 'secret' | docker compose exec -T miniid miniid user passwd --realm homelab alice`.
- The image's health check runs `miniid healthcheck`, which requests `/healthz` on the management port inside the container.

## Generating keys and passwords

`miniid generate` prints random values from the operating system's secure random source. It needs no configuration and no running server, and stores nothing.

| Command | Prints | Use it for |
|---|---|---|
| `miniid generate api-key` | 32 random bytes, base64url (43 characters) | `MINIID_MANAGEMENT_API_KEY` |
| `miniid generate encryption-key` | 32 random bytes, base64url (43 characters) | `MINIID_ENCRYPTION_KEY` |
| `miniid generate env` | Both of the above as `.env` lines | A new `.env` |
| `miniid generate secret [--bytes N]` | N random bytes, base64url (default 32, 16 to 1024) | Any other secret, e.g. an app's session secret |
| `miniid generate password [--length N]` | Letters and digits without look-alikes such as `0`/`O` and `1`/`l` (default 24 characters, 12 to 256) | A user's initial password |

Each value is printed on its own line, so the output can be redirected straight into a secret file; the trailing newline is ignored when miniid reads a `_FILE`. The values use only letters, digits, `-` and `_`, so they need no quoting in `.env` files or shells.

```sh
miniid generate api-key > secrets/management_api_key
miniid generate password    # then type it at the prompt of `miniid user create` or `user passwd`
```

Client secrets are not made this way: miniid generates them when a client is created (`miniid client create`) or rotated (`miniid client rotate-secret`) and stores only their hash.

## Configuration

All settings come from environment variables. On start, miniid also loads `.env` from the current directory (or the file named by `MINIID_ENV_FILE`); variables already set in the environment take precedence over the file. See [.env.example](.env.example).

`.env` lines are `KEY=value` (optionally prefixed with `export `). Values are taken literally: there is no `$VAR` expansion, so a secret containing `$` is used exactly as written. Wrap a value in single quotes to keep it verbatim (including `#`), or in double quotes to use `\"`, `\\` and `\n` escapes. An unquoted value ends at ` #`, which starts a comment.

| Variable | Default | |
|---|---|---|
| `MINIID_DB_PATH` | `miniid.db` | SQLite database file |
| `MINIID_HTTP_HOST` | `127.0.0.1` | Bind address for the login pages and OIDC/SAML endpoints; `0.0.0.0` for all interfaces |
| `MINIID_HTTP_PORT` | `8080` | Port for the same |
| `MINIID_PUBLIC_URL` | `http://localhost:$MINIID_HTTP_PORT` | URL users and apps reach miniid on; every issuer and endpoint derives from it. No credentials, query or fragment |
| `MINIID_TRUST_PROXY` | `false` | Behind exactly one reverse proxy: take the client IP (for login rate limiting) from the last `X-Forwarded-For` entry, the one the proxy appends |
| `MINIID_MANAGEMENT_PORT` | `8081` | Management API port, bound to `127.0.0.1` only |
| `MINIID_MANAGEMENT_API_KEY` | **required** | Bearer key for the management API, at least 24 characters |
| `MINIID_ENCRYPTION_KEY` | **required** | Encrypts the realms' private signing keys in the database (AES-256-GCM), at least 32 characters. It must stay the same: keep it with your backups. A wrong key stops the server at startup |

`MINIID_MANAGEMENT_API_KEY` and `MINIID_ENCRYPTION_KEY` can instead be read from a file: set `<NAME>_FILE` to its path (one trailing newline is ignored). This is how Docker secrets are passed.

`miniid serve` exits with an error listing every required variable that is missing or invalid. The CLI only needs `MINIID_MANAGEMENT_API_KEY` (and `MINIID_MANAGEMENT_PORT` if not the default).

The CLI also reads `.env` from the current directory, and sends the API key (and any password you type) to the management port it finds there. Run it only from directories you trust: a `.env` planted in a shared or downloaded folder could point it at another local program.

Older versions had a master realm with an initial administrator. Its `MINIID_MASTER_REALM_*` variables are now ignored, and `miniid serve` logs a warning while any of them is set. An existing database keeps that realm and its users as an ordinary realm, which can be deleted like any other; its administrators administer that realm only (see [Realm administrators](#realm-administrators)).

miniid logs to stderr, one line per request: listener (`http` or `management`), method, path, status, duration and client IP. A refused request (4xx, logged at `WARN`) also gets the reason, such as the unknown `client_id`, the redirect URI that is not registered, or why client authentication failed; failures (5xx) are logged at `ERROR` with the error. Query strings, passwords and secrets are never logged. Successful `/healthz` checks are not logged.

Use HTTPS outside local testing: session cookies are only marked `Secure` when the public URL is `https`.

## Realms

A realm is an isolated set of users and clients with its own signing key, login page and SSO session. URLs follow Keycloak's layout, so apps with a "Keycloak" preset usually work:

| | URL |
|---|---|
| OIDC issuer | `https://id.example.com/realms/<realm>` |
| OIDC discovery | `https://id.example.com/realms/<realm>/.well-known/openid-configuration` |
| SAML IdP metadata | `https://id.example.com/realms/<realm>/protocol/saml/descriptor` |
| SAML SSO (Redirect and POST bindings) | `https://id.example.com/realms/<realm>/protocol/saml` |
| User account page (change password) | `https://id.example.com/realms/<realm>/account` |
| Admin pages (realm administrators) | `https://id.example.com/realms/<realm>/admin` |

### Signing in with username or email

Each realm chooses what its login form accepts: **username or email** (the default for new realms), **username only**, or **email only**. Set it with `miniid realm update NAME --login-with username|email|username_or_email`, or `PATCH /api/realms/{realm}` with `{"login_with": "..."}`.

- Email sign-in only matches addresses marked **verified**. A user whose address is unverified signs in with their username (unless the realm is email-only, where they cannot sign in until it is verified).
- Email addresses are unique within a realm, ignoring case. Creating or editing a user with an address another user of the realm has is refused. The same address may exist in different realms.
- In "username or email" mode, input that matches a verified email is treated as an email first, then as a username.
- Failed attempts count against the account, whichever identifier was typed.

## Realm administrators

A user with the admin flag manages their own realm at `/realms/<realm>/admin`, on the HTTP port:

- **Users**: create, edit, make administrator, disable, set a password, sign out everywhere, delete.
- **Clients**: create OIDC (confidential or public) and SAML clients, edit them, rotate a secret, delete. Every client needs a display name; an OIDC client ID is made from it, and **Generate** makes a new one. A new or rotated secret is shown once.
- **Settings**: display name, sign-in mode, logo, custom CSS, token and session lifetimes, signing key rotation.

The flag grants nothing outside the administrator's realm; creating and deleting realms stays with the CLI. Grant it with `miniid user create --admin` or `miniid user update --realm R USERNAME --admin=true` (in the pages, administrators can also make other users of their realm administrators). The account page links to the admin pages for administrators.

- The admin pages need a sign-in from the last hour; after that, miniid asks for the password again.
- Every form carries the session's CSRF token. The realm's custom CSS and logo are not applied to them, so a broken stylesheet cannot lock administrators out.
- Administrators cannot remove their own admin flag, disable or delete themselves, or switch the realm to email-only sign-in without a verified address of their own. Another administrator, or the CLI, can.
- Every change is logged with the realm and the administrator who made it (`msg="admin: user created"` and so on).

An existing database from when miniid had a master realm keeps its administrators' flags: they now administer that realm only.

## Connecting an app with OIDC

1. Create a realm, the client and a user:

   ```sh
   miniid realm create homelab --display-name "Home Lab"
   miniid client create --realm homelab --client-id homelab-oidc --name "Home Lab OIDC" \
     --redirect-uri https://homelab.example.com/<callback path from the app's docs>
   miniid user create --realm homelab --username alice --email alice@example.com --groups admins,music
   ```

   The client is confidential (the app's server keeps a secret; true of most self-hosted apps); add `--public` for browser or mobile apps, which must then use PKCE. The redirect URI must match the app's callback exactly.
2. Copy the client secret printed after creation. It is shown only once; `miniid client rotate-secret` makes a new one.
3. In the app's OIDC settings:
   - Issuer / discovery URL: `https://id.example.com/realms/homelab` (some apps want the full `/.well-known/openid-configuration` URL)
   - Client ID and secret: from steps 1–2
   - Scopes: `openid profile email` (add `groups` if the app maps groups to roles)

Change a client later with `miniid client update --realm homelab homelab-oidc --redirect-uri ...` (repeat the flag for several URIs; the list is replaced).

### What miniid supports

- Authorization code flow, with PKCE (`S256` only); public clients must use it
- Client auth: `client_secret_basic`, `client_secret_post`, or `none` for public clients
- Refresh tokens, rotated on every use and tied to the SSO session (signing out revokes them)
- ID and access tokens are RS256 JWTs; keys at the JWKS endpoint, rotated with `miniid realm rotate-key REALM`
- Claims by scope: `profile` → `preferred_username`, `name`, `given_name`, `family_name`; `email` → `email`, `email_verified`; `groups` → `groups`
- `userinfo`, token revocation (RFC 7009), RP-initiated logout (`id_token_hint`, `post_logout_redirect_uri`, `state`)
- `prompt=none|login`, `max_age`, `login_hint`, and the `iss` authorization response parameter (RFC 9207)

Not supported: implicit and hybrid flows, client credentials, dynamic client registration, consent screens, request objects.

## Connecting an app with SAML

1. Create the client with the **SP entity ID** the app uses, plus either its **ACS URL** or its SP metadata XML: `miniid client create --realm homelab --protocol saml --client-id https://wiki.example.com/saml/metadata --name "Wiki" --redirect-uri https://wiki.example.com/saml/acs` (or `--saml-metadata sp.xml`).
2. Pick the NameID: email (default; the user needs a verified address), username, or a persistent opaque ID. The persistent ID is pairwise: each SP gets a different, stable value for the same user, so SPs cannot correlate users. Metadata XML must describe the same entity ID as the client.
3. Give the app the IdP metadata URL (`.../protocol/saml/descriptor`), or the SSO URL and the certificate it contains.

Choose which attributes the app receives, per client (all by default): **username** (`username`, `uid`), **email** (`email`, `mail`, `eduPersonPrincipalName`, verified addresses only), **name** (`cn`, `givenName`, `sn`) and **groups** (`groups`), with `--saml-attributes username,email` or `none` on `client create` or `client update`.

Assertions are signed with the realm key and valid for 2 minutes. SP requests signed with SHA-1 are refused. Email attributes are only sent for verified addresses. A signed AuthnRequest is answered once; replays are refused. IdP- and SP-initiated single logout are not supported yet. After rotating the realm's signing key, give SAML apps the new metadata.

## Login page customization

Per realm: display name, logo URL and custom CSS, set with `miniid realm update NAME --display-name TEXT --logo-url https://... --custom-css theme.css` (an empty value removes the logo or CSS). The CSS is applied to the realm's login, account and logout pages, after the built-in stylesheet. It may not contain `</style>` and is limited to 64 KB; the logo must be an `http` or `https` URL.

The pages use [shadcn](https://ui.shadcn.com/) theme variables, so most branding is a matter of overriding them on `:root`. The pages follow the system light or dark mode; put dark values in a `prefers-color-scheme` media query. The body has class `realm` and the card `realm-card`:

```css
:root { --primary: oklch(0.65 0.19 45); --primary-foreground: white; --radius: 0.25rem; }
@media (prefers-color-scheme: dark) { :root { --background: #0b1d2a; } }
.realm-card { box-shadow: 0 10px 30px rgb(0 0 0 / 0.25); }
```

Useful variables: `--background`, `--foreground`, `--card`, `--primary`, `--primary-foreground`, `--muted-foreground`, `--border`, `--input`, `--ring`, `--destructive`, `--radius`. For another typeface, set `font-family` on `body`.

## CLI and management API

`miniid serve` runs the server, and `miniid generate` makes keys and passwords offline (see [Generating keys and passwords](#generating-keys-and-passwords)). Every other command is a client of the **management API**, a JSON API the server serves on `127.0.0.1:$MINIID_MANAGEMENT_PORT`. The CLI reads the same `.env`/environment to find the port and API key, so the server must be running, and the CLI never opens the SQLite file itself.

```
miniid serve
miniid healthcheck
miniid generate api-key | encryption-key | env | secret [--bytes N] | password [--length N]
miniid realm   create NAME [--display-name TEXT] [--login-with MODE] | list | delete NAME
               update NAME [--display-name TEXT] [--login-with username|email|username_or_email]
                           [--logo-url URL] [--custom-css FILE]
               rotate-key NAME
miniid client  create --realm R --client-id ID [--protocol oidc|saml] [--redirect-uri URI ...]
                      [--post-logout-uri URI ...] [--public] [--name TEXT]
                      [--saml-metadata FILE] [--nameid email|username|persistent]
                      [--saml-attributes username,email,name,groups|none]
               update --realm R ID [--name TEXT] [--redirect-uri URI ...] [--post-logout-uri URI ...]
                      [--saml-metadata FILE] [--nameid MODE] [--saml-attributes LIST]
               list --realm R | delete --realm R ID | rotate-secret --realm R ID
miniid user    create --realm R --username U [--email E] [--first-name F] [--last-name L]
                      [--groups a,b] [--admin]
               update --realm R USERNAME [--email E] [--first-name F] [--last-name L]
                      [--groups a,b] [--admin=true|false] [--disabled=true|false]
               list --realm R | passwd --realm R USERNAME | delete --realm R USERNAME
               logout --realm R USERNAME   (end sessions, revoke refresh tokens)
```

Update commands change only the flags given.

Passwords are prompted for, or read from the first line of stdin when piped. In Docker, run the CLI inside the server's container (`docker exec`), since the API only listens on that container's loopback.

The API itself, all under `Authorization: Bearer $MINIID_MANAGEMENT_API_KEY`:

| Method and path | |
|---|---|
| `GET /api/realms`, `POST /api/realms` | List / create realms (`{"name", "display_name"}`) |
| `GET`, `PATCH`, `DELETE /api/realms/{realm}` | Get / update (`display_name`, `login_with`, `logo_url`, `custom_css`, `access_token_ttl`, `refresh_token_ttl`, `session_ttl`) / delete a realm and everything in it |
| `POST /api/realms/{realm}/rotate-key` | Make a new signing key active; the previous one stays published |
| `GET`, `POST /api/realms/{realm}/clients` | List / create clients (`name`, the display name, is required); the response to creation carries the `secret` once |
| `GET`, `PATCH`, `DELETE /api/realms/{realm}/clients/{client_id}` | `PATCH` changes `name`, `redirect_uris`, `post_logout_redirect_uris` and, for SAML, `saml_metadata`, `saml_nameid`, `saml_attributes`. Client IDs that are URLs (SAML entity IDs) are path-escaped |
| `POST /api/realms/{realm}/clients/{client_id}/secret` | Rotate the secret |
| `GET`, `POST /api/realms/{realm}/users` | List / create users (`password` required on creation; `is_admin` makes a realm administrator) |
| `GET`, `PATCH`, `DELETE /api/realms/{realm}/users/{username}` | `PATCH` changes only the fields given |
| `PUT /api/realms/{realm}/users/{username}/password` | `{"password": "..."}`; ends the user's sessions |
| `POST /api/realms/{realm}/users/{username}/logout` | End the user's sessions and revoke their refresh tokens |

`GET /healthz` on the same port needs no key: it answers `{"status":"ok"}` with 200 when the database responds, 503 otherwise.

## Security notes

- Passwords are hashed with Argon2id. Client secrets, session IDs, codes and refresh tokens are stored only as SHA-256 hashes.
- Login attempts are rate-limited: 10 per account or typed identifier and 50 per client IP within 15 minutes, counted before the password is checked so parallel requests cannot exceed them. A locked account gets the same "invalid username or password" answer as a wrong password, so lockouts do not reveal which usernames and emails exist. The current-password check on the account page shares the account's budget. Behind a proxy, set `MINIID_TRUST_PROXY=true` so the real IP is used.
- Argon2 hashing (64 MiB each) runs a bounded number of times in parallel; extra login attempts wait instead of exhausting memory. Passwords are limited to 1024 bytes.
- Disabling a user, changing their password or "Sign out everywhere" ends their sessions and revokes refresh tokens. The userinfo endpoint then refuses their access tokens; other resource servers that validate access tokens locally accept them until they expire (5 minutes by default, at most 24 hours).
- RP-initiated logout skips the confirmation page only for an `id_token_hint` issued for the current session and user.
- Authorization codes and refresh tokens are bound to their client: another client presenting one gets an error and cannot invalidate it.
- The database is created readable by its owner only (`0600`; SQLite gives `-wal` and `-shm` the same mode). It holds every realm's private signing keys, so treat the file and its backups like a private key. An existing database keeps its permissions: check them with `ls -l`.
- Realm private signing keys are encrypted in the database with `MINIID_ENCRYPTION_KEY`; a copy of the database alone cannot forge tokens. Deleted data is overwritten (SQLite `secure_delete`).
- Under an `https` public URL, cookies use the `__Host-` prefix, so other subdomains cannot plant or overwrite them.
- IPv6 clients are rate-limited per /64 network.
- SAML: SHA-1 signatures are refused, each SP gets only the attribute groups configured for it, SP metadata is capped at 256 KB, and the auto-POST page has a CSP allowing only its own scripts.
- The HTML pages' CSP allows scripts only from miniid itself or inline with a fresh per-response nonce (`script-src 'self' 'nonce-…'`), so markup injected into a page cannot run scripts. The realm's custom `<style>` element applies only with the same nonce, and everything rendered is HTML-escaped by templ. The stylesheet is served from the binary; the pages load nothing from other origins except a realm's logo.
- Back up the SQLite file together with the encryption key. With WAL mode, copy `miniid.db` together with `miniid.db-wal`, or use `sqlite3 miniid.db ".backup backup.db"`.

## Development

The UI is [templ](https://templ.guide/) with [shadcn-templ](https://github.com/axadrn/shadcn-templ) components and Tailwind CSS v4:

- `internal/ui/views`: the pages (`.templ`).
- `internal/ui/components`: shadcn-templ components, installed with `go tool shadcn-templ add <name>` (configured in `components.json`).
- `internal/ui/assets`: the Tailwind entry `css/input.css` and the generated stylesheet, embedded in the binary.

Only components without JavaScript are used. Generated files (`*_templ.go`, `output.css`) are not committed, so run `go generate ./...` before building or testing (see [Building](#building)). Then, from the repository root:

```sh
go test ./...
go vet ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

`go generate` runs the two `//go:generate` lines in [internal/ui/assets/assets.go](internal/ui/assets/assets.go): `go tool templ generate`, then the Tailwind build. The order matters: Tailwind reads class names from the generated code.

templ and shadcn-templ are pinned as Go tools in `go.mod` (`go tool ...`), so nothing needs installing besides Go. The Tailwind standalone CLI is run through `go run ./tools/tailwind`, which downloads the pinned version to `bin/` on first use and checks the release's SHA-256. The Docker build does the same.

To run with restarts on changes, generate once, then start these two in separate terminals (reload the browser yourself):

```sh
go run ./tools/tailwind -i internal/ui/assets/css/input.css -o internal/ui/assets/css/output.css --watch=always
go tool templ generate --watch --watch-pattern="(.+\.go$)|(.+\.templ$)|(.+output\.css$)" --cmd="go run ./cmd/miniid serve"
```

The tests drive full OIDC (code + PKCE, refresh, userinfo, logout) and SAML flows against an in-process server, validating SAML responses with crewjam/saml's service provider.

## License
MIT
