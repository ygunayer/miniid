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
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
```

The tests drive complete OIDC flows (code with PKCE, refresh, userinfo, logout) and SAML flows against an in-process server, validating SAML responses with crewjam/saml's service provider. Separate `*security*_test.go` files pin down security properties, such as CSRF checks, cookie flags, rate limits and CSP nonces, so regressions fail loudly.

## Continuous integration

[.github/workflows/ci.yml](../.github/workflows/ci.yml) runs on every push to `main` and every pull request: `go generate`, a `gofmt` check, `go vet`, the tests, govulncheck, and a Docker build for `linux/amd64` and `linux/arm64`. It publishes nothing.

The workflows' actions are pinned to commit SHAs, with the version in a comment, like the Dockerfile's base images.

## Releasing

The version lives in one place: `Version` in [internal/version/version.go](../internal/version/version.go). `miniid version` prints it, and `miniid serve` logs it at startup.

To release:

1. Set `Version` to the new version, for example `0.0.2`, and commit it to `main`.
2. Tag that commit and push the tag:

   ```sh
   git tag v0.0.2
   git push origin v0.0.2
   ```

[.github/workflows/release.yml](../.github/workflows/release.yml) then:

1. Refuses to continue if the tag is not `v` + `Version`, and runs the tests again.
2. Builds binaries for Linux, macOS and Windows on amd64 and arm64, packaged as `miniid_<version>_<os>_<arch>.tar.gz` (`.zip` for Windows), each with the README and `.env.example`, plus a SHA-256 checksums file.
3. Builds and pushes the Docker image for `linux/amd64` and `linux/arm64` to [`ygunayer/miniid`](https://hub.docker.com/r/ygunayer/miniid) on Docker Hub, tagged `<version>`, `<major>.<minor>` and `latest`, with provenance and an SBOM attached.
4. Creates the GitHub Release with the binaries and generated release notes.

A version with a suffix, such as `0.1.0-rc.1`, becomes a pre-release: its image gets only its own tag, not `latest` or `<major>.<minor>`, and the GitHub Release is marked as a pre-release.

The Docker Hub push needs two repository secrets (**Settings → Secrets and variables → Actions**):

- `DOCKERHUB_USERNAME`: the Docker Hub user.
- `DOCKERHUB_TOKEN`: a Docker Hub personal access token with **Read & Write** access, made under **Account settings → Personal access tokens**.

## Documentation

The guides and references live in `docs/` as Markdown. Screenshots are in `docs/images`, taken at 1100 pixels wide (820 for the sign-in pages) from a demo server with the `homelab` and `acme` realms.
