# Running with Docker

The repository's [compose.yaml](../compose.yaml) builds miniid from the [Dockerfile](../Dockerfile) and runs it with the database in a named volume. The image is a static binary on distroless, running as a non-root user.

## Published images

Releases are published to Docker Hub as [`ygunayer/miniid`](https://hub.docker.com/r/ygunayer/miniid), for `linux/amd64` and `linux/arm64`:

| Tag | Follows |
|---|---|
| `0.0.1` | That exact release |
| `0.0` | The newest patch release of 0.0 |
| `latest` | The newest release |

To use a published image instead of building one, replace the `build: .` and `image: miniid:local` lines of `compose.yaml` with:

```yaml
    image: ygunayer/miniid:0.0.1
```

and use `ygunayer/miniid:0.0.1` in place of `miniid:local` in the commands below, skipping `docker compose build`. Pinning an exact version means upgrades happen when you change it; see [Upgrading](guides/operations.md#upgrading).

## Set up

From the repository root:

```sh
cp .env.example .env          # set MINIID_PUBLIC_URL; leave the two secrets empty
docker compose build

mkdir -m 700 secrets
docker run --rm miniid:local generate api-key > secrets/management_api_key
docker run --rm miniid:local generate encryption-key > secrets/encryption_key
chmod 644 secrets/*           # readable by the container's user; the 700 directory keeps other host users out

docker compose up -d
```

Then create a realm and its administrator. CLI commands run inside the container, because the management API never leaves it:

```sh
docker compose exec miniid miniid realm create homelab --display-name "Home Lab"
docker compose exec -it miniid miniid user create --realm homelab --username admin --email you@example.com --admin
```

`-it` lets the command prompt for the password. To pipe one in instead, use `-T`:

```sh
echo 'the-password' | docker compose exec -T miniid miniid user passwd --realm homelab alice
```

Open `https://<your public URL>/realms/homelab/account` and sign in. From there, continue with [Getting started, step 5](getting-started.md#5-sign-in).

## What the compose file does

- **Secrets.** The API key and encryption key are passed as Docker secrets (the `*_FILE` variables), so they do not appear in `docker inspect`. Don't also set them in `.env`: setting both a variable and its `_FILE` is an error.
- **Ports.** miniid is published on `127.0.0.1:8080` only, for a reverse proxy on the same host. To reach it from other machines, change the `ports` entry, but put HTTPS in front of it either way.
- **Fixed settings.** Inside the container miniid listens on `0.0.0.0:8080` and keeps its database at `/data/miniid.db`; the compose file sets `MINIID_HTTP_HOST`, `MINIID_HTTP_PORT` and `MINIID_DB_PATH`, so those values in `.env` are ignored.
- **Lockdown.** Read-only root filesystem, no Linux capabilities, `no-new-privileges`, and process and memory limits. Only the `/data` volume is writable.
- **Health check.** The image runs `miniid healthcheck`, which asks the management port's `/healthz` whether the database responds.
- **Pinned images.** The Dockerfile's base images are pinned by digest. To update one, run `docker buildx imagetools inspect <image:tag>` and replace its digest.

## Behind a reverse proxy

miniid serves plain HTTP and expects a reverse proxy to terminate HTTPS for `MINIID_PUBLIC_URL`. Point the proxy at port 8080 and set, in `.env`:

```sh
MINIID_PUBLIC_URL=https://id.example.com
MINIID_TRUST_PROXY=true
```

`MINIID_TRUST_PROXY=true` makes miniid take the client's IP address from the last `X-Forwarded-For` entry, the one your proxy adds, so sign-in rate limiting applies per visitor rather than to the proxy. Enable it only when exactly one proxy sits in front of miniid and nothing can reach miniid around it.

Caddy (adds `X-Forwarded-For` by itself):

```caddy
id.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

nginx:

```nginx
server {
    listen 443 ssl;
    server_name id.example.com;
    # ssl_certificate ... ;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

miniid builds every URL from `MINIID_PUBLIC_URL`, so it does not need `X-Forwarded-Proto` or `X-Forwarded-Host`. Serve it at the root of its own host name: the realm URLs start with `/realms/`.

## Backups

The database lives in the `miniid-data` volume (Compose prefixes it with the project name; `docker volume ls` shows it). Stop miniid briefly and copy the volume's files:

```sh
docker compose stop miniid
docker run --rm -v miniid_miniid-data:/data -v "$PWD/backup:/backup" alpine cp -a /data/. /backup/
docker compose start miniid
```

Keep `secrets/encryption_key` with every backup. See [Operations](guides/operations.md#backups) for restoring.
