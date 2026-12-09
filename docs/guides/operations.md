# Operating miniid

Day-to-day running: backups, keys, logs, health checks and upgrades. For Docker specifics, see [Running with Docker](../docker.md).

## Backups

Everything miniid knows is in one SQLite database (`MINIID_DB_PATH`, `miniid.db` by default): realms, users, clients, sessions and the realms' signing keys. The signing keys are encrypted with `MINIID_ENCRYPTION_KEY`, so **a backup is the database plus the encryption key**. One without the other cannot be restored.

miniid runs SQLite in WAL mode, so recent changes may still be in `miniid.db-wal`. Take a consistent copy either way:

- **While running**, with the `sqlite3` tool: `sqlite3 miniid.db ".backup backup.db"`.
- **Stopped**: copy `miniid.db` together with `miniid.db-wal` and `miniid.db-shm` if they exist.

Treat backups like a private key: with the encryption key, they can sign tokens for every realm. miniid creates the database readable by its owner only (`0600`); keep copies just as private.

### Restoring

1. Stop miniid.
2. Put the backup in place as `MINIID_DB_PATH`, and remove any `-wal` and `-shm` files left next to it.
3. Set `MINIID_ENCRYPTION_KEY` to the key that was in use when the backup was made.
4. Start miniid. If the key is wrong, it stops at startup with an error instead of running with keys it cannot use.

Sessions and refresh tokens restore with the database, so users signed in at backup time may stay signed in.

## Signing keys

Each realm signs its ID tokens, access tokens and SAML responses with its own RSA key. Rotate it periodically, or at once if you suspect it leaked:

```sh
miniid realm rotate-key homelab
```

or **Rotate signing key** in the realm [settings](admin-pages.md#settings). The new key signs from then on; the previous one stays published at the JWKS endpoint, so tokens it signed keep validating until they expire. OIDC apps pick up the new key on their own. SAML apps that stored the IdP certificate need the new metadata.

The encryption key (`MINIID_ENCRYPTION_KEY`) cannot be changed in place: it must stay the same for the life of the database.

## Logs

miniid logs to stderr in `key=value` form, one line per request:

```
time=2026-12-08T17:06:11.570+03:00 level=INFO msg=request server=http method=GET path=/realms/homelab/login status=200 duration=1.2ms ip=203.0.113.7
```

- `server` is the listener, `http` or `management`.
- Refused requests (4xx) are logged at `WARN` with the reason, such as an unknown `client_id`, an unregistered redirect URI, or why client authentication failed. Failures (5xx) are logged at `ERROR` with the error.
- Admin page changes are logged as `msg="admin: ..."` with the realm and administrator.
- At startup, miniid logs its listeners and the realms it serves.
- Query strings, passwords and secrets are never logged, and successful health checks are left out.

## Health checks

`GET /healthz` on the management port answers `{"status":"ok"}` with status 200 when the database responds, and 503 otherwise. It needs no API key. `miniid healthcheck` makes the same request and exits non-zero on failure, for container health checks:

```sh
miniid healthcheck && echo healthy
```

## Upgrading

Stop miniid, back up, replace the binary (or rebuild the image), and start it. Database changes are applied automatically at startup.

### From a version with a master realm

Older versions had a master realm with an initial administrator, configured with `MINIID_MASTER_REALM_*` variables. Those variables are now ignored, and `miniid serve` logs a warning while any of them is set; remove them. The old master realm stays as an ordinary realm, which you can keep or delete (`miniid realm delete master`). Its administrators keep their flag and now administer that realm only.
