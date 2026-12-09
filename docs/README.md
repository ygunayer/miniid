# miniid documentation

## Start here

- [Getting started](getting-started.md): build, configure, create a realm and an administrator, sign in.
- [Running with Docker](docker.md): the compose setup, a reverse proxy with HTTPS, and backups.

## Guides

- [Managing a realm in the browser](guides/admin-pages.md): users, clients and settings in the admin pages.
- [Connecting an app with OpenID Connect](guides/connect-oidc-app.md), with a complete Grafana example and troubleshooting.
- [Connecting an app with SAML](guides/connect-saml-app.md).
- [Branding the sign-in pages](guides/branding.md): display name, logo and custom CSS.
- [Operating miniid](guides/operations.md): backups and restores, signing keys, logs, health checks, upgrades.

## Reference

- [Configuration](reference/configuration.md): environment variables, `.env`, generating secrets, realm settings.
- [CLI](reference/cli.md): every command and flag.
- [Management API](reference/management-api.md): the JSON API behind the CLI.
- [Endpoints and protocol support](reference/endpoints.md): URLs, and what OIDC and SAML features are supported.

## Background

- [Security](security.md): how credentials, sessions and keys are protected, and what is left to you.
- [Architecture](architecture.md): listeners, realms, storage and code layout.
- [Development](development.md): building, the UI stack, tests.
