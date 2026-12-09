# miniid

miniid is a minimal identity provider for pet projects and home labs: single sign-on for your self-hosted apps, without running Keycloak.

- **OpenID Connect and SAML 2.0**, with URLs in Keycloak's layout, so apps' "Keycloak" presets usually work.
- **Realms**: separate sets of users and apps, each with its own sign-in page and signing key.
- **Sign-in with username or email**, a self-service account page, and groups for role mapping.
- **Admin pages in the browser** for each realm's administrators: users, apps and settings.
- **Branding**: display name, logo and custom CSS per realm, in light and dark mode.
- **One Go binary and one SQLite file.** No database server, no Java, no external services. Docker setup included.

| Sign-in page | Admin pages |
|---|---|
| ![The sign-in page](docs/images/login.png) | ![The clients list in the admin pages](docs/images/admin-clients.png) |

## Install

- **Docker**: `docker pull ygunayer/miniid` (linux/amd64 and linux/arm64); see [Running with Docker](docs/docker.md).
- **Binaries** for Linux, macOS and Windows are on the [releases page](https://github.com/ygunayer/miniid/releases).
- **From source**, with Go, as below.

## Quick start

With Go installed:

```sh
git clone https://github.com/ygunayer/miniid.git && cd miniid
go generate ./... && go build -trimpath ./cmd/miniid

cp .env.example .env      # set MINIID_PUBLIC_URL, e.g. http://localhost:8080
./miniid generate env     # paste the two lines it prints into .env
./miniid serve
```

In another terminal, create a realm and its administrator, then open `http://localhost:8080/realms/homelab/admin`:

```sh
./miniid realm create homelab --display-name "Home Lab"
./miniid user create --realm homelab --username admin --email you@example.com --admin
```

On Windows, run `.\miniid.exe`. For Docker, see [Running with Docker](docs/docker.md). The full walkthrough is in [Getting started](docs/getting-started.md).

## Documentation

**Guides**

- [Getting started](docs/getting-started.md) and [Running with Docker](docs/docker.md), including a reverse proxy with HTTPS
- [Managing a realm in the browser](docs/guides/admin-pages.md)
- [Connecting an app with OpenID Connect](docs/guides/connect-oidc-app.md), with a Grafana example
- [Connecting an app with SAML](docs/guides/connect-saml-app.md)
- [Branding the sign-in pages](docs/guides/branding.md)
- [Operating miniid](docs/guides/operations.md): backups, signing keys, logs, upgrades

**Reference**

- [Configuration](docs/reference/configuration.md)
- [Endpoints and protocol support](docs/reference/endpoints.md)
- [Management API](docs/reference/management-api.md)
- [Security](docs/security.md), [Architecture](docs/architecture.md), [Development](docs/development.md)

## CLI

Besides `serve`, the binary is the tool for managing realms, clients and users. It talks to the running server's management API on `127.0.0.1`, so run it on the server (in Docker: `docker compose exec miniid miniid ...`). Every command and flag is described in the [CLI reference](docs/reference/cli.md).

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

Common tasks:

```sh
# Connect an OIDC app; prints the client secret once
miniid client create --realm homelab --client-id grafana --name "Grafana" \
  --redirect-uri https://grafana.example.com/login/generic_oauth

# Add a user to groups, or make them a realm administrator
miniid user update --realm homelab alice --groups admins,media
miniid user update --realm homelab alice --admin=true

# Reset a password with a generated one
miniid generate password | tee alice-password.txt | miniid user passwd --realm homelab alice

# Sign a user out of everything
miniid user logout --realm homelab alice
```

## License

MIT
