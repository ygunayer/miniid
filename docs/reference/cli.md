# CLI reference

The `miniid` binary is both the server and its command-line tool.

- `miniid serve` runs the server; `miniid generate` makes secrets offline; `miniid healthcheck` checks a running server; `miniid version` prints the version.
- Every other command is a client of the [management API](management-api.md) on `127.0.0.1:$MINIID_MANAGEMENT_PORT`. The server must be running, and the CLI finds its port and API key in the same environment or `.env` (see [Configuration](configuration.md)). The CLI never opens the database itself.
- In Docker, run commands inside the server's container: `docker compose exec miniid miniid ...` (see [Running with Docker](../docker.md)).

```
miniid serve
miniid healthcheck
miniid version
miniid generate api-key | encryption-key | env | secret [--bytes N] | password [--length N]
miniid realm   create NAME [--display-name TEXT] [--login-with MODE] | list | delete NAME
               update NAME [--display-name TEXT] [--login-with username|email|username_or_email]
                           [--logo-url URL] [--custom-css FILE]
               rotate-key NAME
miniid client  create --realm R --client-id ID --name TEXT [--protocol oidc|saml]
                      [--redirect-uri URI ...] [--post-logout-uri URI ...] [--public]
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
               logout --realm R USERNAME
```

Conventions:

- **Update commands change only the flags you give.** Flags that take a list, such as `--redirect-uri`, replace the whole list; repeat the flag for several values.
- **Boolean flags** are set with `--flag` or `--flag=true`, and cleared with `--flag=false`.
- **Passwords** are prompted for without echo, or read from the first line of standard input when it is piped: `miniid generate password | tee alice.txt | miniid user passwd --realm homelab alice`.
- **Deleting asks no confirmation.**

## Server

| Command | |
|---|---|
| `miniid serve` | Run the server until interrupted (Ctrl+C or SIGTERM), then shut down gracefully |
| `miniid healthcheck` | Ask the running server's `/healthz`; exit 0 when healthy, 1 otherwise |
| `miniid version` | Print the version, Go version and platform, such as `miniid 0.0.1 (go1.26.11, linux/amd64)` |

## generate

Prints a random value; needs no configuration and no server. See [Generating secrets](configuration.md#generating-secrets).

| Command | Prints |
|---|---|
| `generate api-key` | A management API key |
| `generate encryption-key` | An encryption key |
| `generate env` | Both, as `.env` lines |
| `generate secret [--bytes N]` | N random bytes, base64url (default 32, 16 to 1024) |
| `generate password [--length N]` | A password of letters and digits (default 24, 12 to 256) |

## realm

| Command | |
|---|---|
| `realm create NAME` | Create a realm. `NAME` is used in URLs: lowercase letters, digits, `-` and `_`. Prints the issuer URL |
| `realm update NAME` | Change the realm's settings |
| `realm list` | List realms with their display name, sign-in mode and issuer |
| `realm delete NAME` | Delete the realm with all its users, clients and sessions |
| `realm rotate-key NAME` | Make a new signing key; the previous one stays published (see [Signing keys](../guides/operations.md#signing-keys)) |

| Flag | Commands | |
|---|---|---|
| `--display-name TEXT` | create, update | Heading of the realm's pages |
| `--login-with MODE` | create, update | `username_or_email` (default), `username` or `email` |
| `--logo-url URL` | update | `http(s)` URL of a logo; `""` removes it |
| `--custom-css FILE` | update | File with CSS for the sign-in pages; `""` removes it. See [Branding](../guides/branding.md) |

Token and session lifetimes are set in the [admin pages](../guides/admin-pages.md#settings) or the [management API](management-api.md#realms).

## client

| Command | |
|---|---|
| `client create --realm R --client-id ID --name TEXT` | Create a client. A confidential OIDC client's secret is printed once |
| `client update --realm R ID` | Change a client |
| `client list --realm R` | List clients with protocol, type and redirect URIs |
| `client delete --realm R ID` | Delete a client |
| `client rotate-secret --realm R ID` | Make a new secret and print it once; the old one stops working |

`ID` is the client ID, or for SAML the entity ID, even when it is a URL.

| Flag | Commands | |
|---|---|---|
| `--client-id ID` | create | OIDC client ID, or SAML SP entity ID |
| `--name TEXT` | create (required), update | Display name |
| `--protocol oidc\|saml` | create | Default `oidc` |
| `--redirect-uri URI` | create, update | OIDC redirect URI or SAML ACS URL; repeatable |
| `--post-logout-uri URI` | create, update | OIDC post-logout redirect URI; repeatable |
| `--public` | create | OIDC public client: no secret, PKCE required |
| `--saml-metadata FILE` | create, update | SP metadata XML; supplies ACS URLs and the SP's signing certificate |
| `--nameid MODE` | create, update | SAML NameID: `email` (default), `username` or `persistent` |
| `--saml-attributes LIST` | create, update | Attribute groups to send: any of `username,email,name,groups`, or `none`. Default all |

See [Connecting an OIDC app](../guides/connect-oidc-app.md) and [Connecting a SAML app](../guides/connect-saml-app.md).

## user

| Command | |
|---|---|
| `user create --realm R --username U` | Create a user; prompts for the password |
| `user update --realm R USERNAME` | Change a user |
| `user list --realm R` | List users with email, groups and flags (`admin`, `disabled`) |
| `user passwd --realm R USERNAME` | Set a new password; ends the user's sessions |
| `user logout --realm R USERNAME` | End the user's sessions and revoke their refresh tokens |
| `user delete --realm R USERNAME` | Delete the user, their sessions and tokens |

| Flag | Commands | |
|---|---|---|
| `--username U` | create | Unique in the realm |
| `--email E` | create, update | Unique in the realm, ignoring case |
| `--email-verified` | create, update | Whether the address is verified. Default `true` on create when an email is given; `--email-verified=false` to mark it unverified. Only verified addresses are used for sign-in and in tokens |
| `--first-name F`, `--last-name L` | create, update | Name claims and attributes |
| `--groups a,b` | create, update | Comma-separated groups; replaces the list. `--groups ""` clears it |
| `--admin` | create, update | Administrator of the realm's [admin pages](../guides/admin-pages.md) |
| `--disabled` | create, update | Cannot sign in; ends their sessions |
