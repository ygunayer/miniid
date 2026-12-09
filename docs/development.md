# Development

How the code is built and tested. For how it fits together, see [Architecture](architecture.md).

## Building

Only Go is needed (the version in `go.mod`):

```sh
go generate ./...
go build -trimpath ./cmd/miniid
```

`go generate` runs the two `//go:generate` lines in [internal/ui/assets/assets.go](../internal/ui/assets/assets.go):

1. `go tool templ generate` turns the `.templ` pages into Go code (`*_templ.go`).
2. The Tailwind CSS build writes `internal/ui/assets/css/output.css`. It runs after templ because Tailwind reads class names from the generated code.

Generated files are not committed. Rerun `go generate ./...` after changing `.templ` files or CSS, and before building or testing a fresh checkout.

The tools are pinned so that nothing needs installing besides Go:

- templ and shadcn-templ are Go tools in `go.mod`, run with `go tool ...`.
- The Tailwind standalone CLI runs through `go run ./tools/tailwind`, which downloads the pinned version to `bin/` on first use and checks the release's SHA-256. The Docker build does the same.

## UI

The pages are [templ](https://templ.guide/) components styled with Tailwind CSS v4 and [shadcn-templ](https://github.com/axadrn/shadcn-templ) components:

- `internal/ui/views`: the pages.
- `internal/ui/components`: shadcn-templ components, added with `go tool shadcn-templ add <name>` (configured in `components.json`).
- `internal/ui/assets`: the Tailwind entry `css/input.css`, the generated stylesheet and `js/admin.js`, all embedded in the binary and served with a content hash in their URL.

Page scripts are fine, as long as the page's CSP allows them: serve them from `internal/ui/assets/js`, or use the per-response nonce for inline ones.

## Running with live reload

Generate once, then run these in two terminals (reload the browser yourself):

```sh
go run ./tools/tailwind -i internal/ui/assets/css/input.css -o internal/ui/assets/css/output.css --watch=always
go tool templ generate --watch --watch-pattern="(.+\.go$)|(.+\.templ$)|(.+output\.css$)" --cmd="go run ./cmd/miniid serve"
```

## Tests and checks

```sh
go test ./...
go vet ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

The tests drive complete OIDC flows (code with PKCE, refresh, userinfo, logout) and SAML flows against an in-process server, validating SAML responses with crewjam/saml's service provider. Separate `*security*_test.go` files pin down security properties, such as CSRF checks, cookie flags, rate limits and CSP nonces, so regressions fail loudly.

## Documentation

The guides and references live in `docs/` as Markdown. Screenshots are in `docs/images`, taken at 1100 pixels wide (820 for the sign-in pages) from a demo server with the `homelab` and `acme` realms.
