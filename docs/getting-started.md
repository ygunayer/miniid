# Getting started

This guide takes you from nothing to a running miniid with one realm, an administrator, and a sign-in page you can open in the browser. It takes about five minutes.

To run miniid in Docker instead, read [Running with Docker](docker.md); the realm and administrator steps below are the same.

## 1. Get the binary

**Download** the archive for your system from the [releases page](https://github.com/ygunayer/miniid/releases) (Linux, macOS and Windows; amd64 and arm64), check it against the release's `miniid_<version>_checksums.txt`, and unpack it. It contains `miniid` (`miniid.exe` on Windows), the README and `.env.example`. Then skip to [step 2](#2-configure).

**Or build it** from source. miniid needs only Go (the version in `go.mod`). The same commands work on Linux, macOS and Windows:

```sh
git clone https://github.com/ygunayer/miniid.git
cd miniid
go generate ./...
go build -trimpath ./cmd/miniid
```

`go generate` creates the files that are not in the repository: the page templates' Go code and the stylesheet. On first use it downloads the Tailwind CSS standalone CLI to `bin/` and checks it against its published SHA-256. `go build` produces `./miniid` (`miniid.exe` on Windows; run it as `.\miniid.exe`).

If the build fails with `pattern css/output.css: no matching files found`, you skipped `go generate`.

## 2. Configure

miniid reads its settings from environment variables or from a `.env` file in the current directory. Start from the example and fill in the two secrets:

```sh
cp .env.example .env
./miniid generate env
```

`generate env` prints two lines, `MINIID_MANAGEMENT_API_KEY=...` and `MINIID_ENCRYPTION_KEY=...`. Paste them into `.env`, replacing the empty ones.

Then set `MINIID_PUBLIC_URL` to the address people will use to reach miniid. For a first try on your own machine, `http://localhost:8080` is fine. In production this is the HTTPS address your reverse proxy serves, such as `https://id.example.com`; every issuer and endpoint URL is derived from it.

> **Keep the encryption key.** It encrypts the realms' signing keys in the database. Without it, the database is useless; with a different one, miniid refuses to start. Back it up together with the database.

All settings are described in the [configuration reference](reference/configuration.md).

## 3. Start the server

```sh
./miniid serve
```

miniid listens on two ports:

- **8080 (HTTP)**: sign-in pages, account pages, admin pages and the OIDC and SAML endpoints. This is what you expose, through a reverse proxy.
- **8081 (management)**: the API the `miniid` CLI uses. It is bound to `127.0.0.1` only and is never exposed.

Leave it running and open another terminal for the next steps.

## 4. Create a realm and its administrator

miniid starts empty. A **realm** is a separate set of users and apps with its own sign-in page; most home labs need just one. Create it, then create a user who administers it:

```sh
./miniid realm create homelab --display-name "Home Lab"
./miniid user create --realm homelab --username admin --email you@example.com --admin
```

`user create` asks for the new user's password. Need one? `./miniid generate password` prints a strong one.

The CLI talks to the running server, so these commands fail if the server is not running. It finds the server and the API key through the same `.env`, so run it from the same directory.

## 5. Sign in

Open `http://localhost:8080/realms/homelab/account` and sign in as `admin`:

![The Home Lab sign-in page](images/login.png)

The account page lets users change their password. Because `admin` is an administrator, it also offers **Manage this realm**:

![The account page of an administrator](images/account.png)

The admin pages at `/realms/homelab/admin` are where you add users and connect apps; see [Managing a realm](guides/admin-pages.md).

## Next steps

- [Connect an app with OpenID Connect](guides/connect-oidc-app.md), such as Grafana, Immich, Nextcloud or Jellyfin (with its SSO plugin).
- [Connect an app with SAML](guides/connect-saml-app.md), for apps that only speak SAML.
- [Brand the sign-in page](guides/branding.md) with your colours, logo and fonts.
- [Put miniid behind a reverse proxy with HTTPS](docker.md#behind-a-reverse-proxy). Use HTTPS for anything beyond a local test: session cookies are only marked `Secure` when the public URL is `https`.
- Set up [backups](guides/operations.md#backups).
