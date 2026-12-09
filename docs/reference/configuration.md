# Configuration reference

miniid is configured with environment variables. On start, both the server and the CLI also load `.env` from the current directory, or the file named by `MINIID_ENV_FILE`. Variables already set in the environment take precedence over the file. [.env.example](../../.env.example) lists them all.

## Variables

| Variable | Default | |
|---|---|---|
| `MINIID_PUBLIC_URL` | `http://localhost:$MINIID_HTTP_PORT` | The URL users and apps reach miniid on. Every issuer and endpoint URL is derived from it. No credentials, query or fragment. Use `https` outside local testing: session cookies are only `Secure`, and `__Host-` prefixed, under an `https` URL |
| `MINIID_HTTP_HOST` | `127.0.0.1` | Address the HTTP listener binds to; `0.0.0.0` for all interfaces |
| `MINIID_HTTP_PORT` | `8080` | Port of the HTTP listener: sign-in, account and admin pages, OIDC and SAML endpoints |
| `MINIID_MANAGEMENT_PORT` | `8081` | Port of the management API, always bound to `127.0.0.1` |
| `MINIID_MANAGEMENT_API_KEY` | **required** | Bearer key for the management API, at least 24 characters. Generate one with `miniid generate api-key` |
| `MINIID_ENCRYPTION_KEY` | **required** | Encrypts the realms' private signing keys in the database (AES-256-GCM), at least 32 characters. Generate one with `miniid generate encryption-key`. It must never change: keep it with your backups. A wrong key stops the server at startup |
| `MINIID_DB_PATH` | `miniid.db` | The SQLite database file. Created, readable by its owner only, if missing |
| `MINIID_TRUST_PROXY` | `false` | Set to `true` behind exactly one reverse proxy: the client IP, used for sign-in rate limiting, is taken from the last `X-Forwarded-For` entry, the one the proxy appends |
| `MINIID_ENV_FILE` | `.env` | The file to load variables from |

`miniid serve` exits with an error listing every required variable that is missing or invalid. The CLI only needs `MINIID_MANAGEMENT_API_KEY`, and `MINIID_MANAGEMENT_PORT` if it is not the default.

### Secrets from files

`MINIID_MANAGEMENT_API_KEY` and `MINIID_ENCRYPTION_KEY` can be read from files instead: set `MINIID_MANAGEMENT_API_KEY_FILE` or `MINIID_ENCRYPTION_KEY_FILE` to the file's path. One trailing newline is ignored. This is how [Docker secrets](../docker.md) are passed. Setting both a variable and its `_FILE` is an error.

### Removed variables

The `MINIID_MASTER_REALM_*` variables of older versions are ignored, and `miniid serve` logs a warning while any of them is set. See [Upgrading](../guides/operations.md#from-a-version-with-a-master-realm).

## The .env file

Lines are `KEY=value`, optionally prefixed with `export `. Blank lines and lines starting with `#` are ignored.

- Values are taken literally. There is no `$VAR` expansion, so a secret containing `$` is used exactly as written.
- An unquoted value ends at ` #`, which starts a comment.
- Single quotes keep a value verbatim, including `#`.
- Double quotes allow the escapes `\"`, `\\` and `\n`.

```sh
MINIID_PUBLIC_URL=https://id.example.com   # comment
MINIID_ENCRYPTION_KEY='value with # inside'
```

The CLI sends the API key, and any password you type, to the management port it finds in `.env`. Run it only from directories you trust: a `.env` planted in a shared or downloaded folder could point it at another program on your machine.

## Generating secrets

`miniid generate` prints random values from the operating system's secure random source. It needs no configuration and no running server, and stores nothing.

| Command | Prints | Use it for |
|---|---|---|
| `miniid generate api-key` | 32 random bytes, base64url (43 characters) | `MINIID_MANAGEMENT_API_KEY` |
| `miniid generate encryption-key` | 32 random bytes, base64url (43 characters) | `MINIID_ENCRYPTION_KEY` |
| `miniid generate env` | Both of the above, as `.env` lines | A new `.env` |
| `miniid generate secret [--bytes N]` | N random bytes, base64url (default 32, 16 to 1024) | Any other secret, such as an app's session secret |
| `miniid generate password [--length N]` | Letters and digits without look-alikes such as `0`/`O` and `1`/`l` (default 24 characters, 12 to 256) | A user's initial password |

Each value is printed on its own line, so the output can go straight into a secret file. The values use only letters, digits, `-` and `_`, so they need no quoting.

Client secrets are not made this way: miniid generates them when a client is created or its secret rotated, and stores only their hash.

## Realm settings

These are set per realm, in the [admin pages](../guides/admin-pages.md#settings), with `miniid realm update`, or through the [management API](management-api.md):

| Setting | Default | |
|---|---|---|
| Display name | The realm's name | Heading of the realm's pages |
| Sign in with | Username or email | `username`, `email` or `username_or_email` |
| Logo URL, custom CSS | None | See [Branding](../guides/branding.md) |
| Access token lifetime | 300 s (5 minutes) | 1 minute to 24 hours: access tokens cannot be revoked, so keep it short |
| Refresh token lifetime | 2592000 s (30 days) | 1 minute to 365 days |
| Session lifetime | 604800 s (7 days) | How long a sign-in lasts across apps; 1 minute to 365 days |
