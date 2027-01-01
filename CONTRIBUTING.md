# Contributing to Netventory

Thanks for taking the time to contribute! Bug reports, feature ideas, documentation fixes and pull requests are all welcome.

## Before you start

- **Security issues** must not be reported publicly – see [SECURITY.md](SECURITY.md).
- For larger changes (new connector, data model change, new page) please open an issue first so we can agree on the
  approach before you invest time.
- Be kind – this project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

Only Docker is required; Go and Node run inside containers.

```sh
# full build: TypeScript check, Vite build, go vet, tests, binary – exactly what CI runs
docker build -t netventory:dev .

# run locally against PostgreSQL
cd deploy && ./gen-secrets.sh && docker compose up -d --build
```

Lint and test the backend without building the image:

```sh
docker run --rm -v "$PWD":/src -w /src golangci/golangci-lint:latest \
  sh -c 'gofmt -l . ; go test ./internal/... ; golangci-lint run ./...'
```

### Project layout

| Path | Content |
|---|---|
| `cmd/netventory` | entry point and CLI subcommands |
| `internal/httpapi` | router, middleware, REST handlers |
| `internal/engine` | connector runs, reconciliation, DNS checks, scheduler |
| `internal/iris`, `internal/irisexport` | DFIR-IRIS client and export to its asset registry |
| `internal/reconcile` | identity matching and duplicate detection (pure functions) |
| `connector/*` | one package per data source; a separate, dependency-free Go module shared with netventory-agent (`cd connector && go test ./...`) |
| `internal/ipam`, `internal/dnscheck` | IP and DNS logic (pure, well tested) |
| `internal/db/migrations` | SQL migrations, embedded and applied on start |
| `web/` | React single-page app, embedded into the binary |
| `deploy/` | Docker Compose and Helm chart |

## Guidelines

- **Tests:** add or update tests for logic you change, especially in `ipam`, `reconcile`, `dnscheck` and connectors
  (use recorded API responses with `httptest`).
- **Migrations:** never edit a released migration – add a new `000N_description.sql`.
- **Connectors are read-only.** They must never change anything in the source system.
- **Dependencies:** prefer the Go standard library. New dependencies need a good reason (maintenance, security record,
  transitive footprint).
- **UI texts:** every string goes through i18n – add it to both `web/src/lib/de.ts` and `web/src/lib/en.ts`.
- **Style:** `gofmt`, `golangci-lint` and `tsc` must pass. Keep functions small and comments about the *why*.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Make your change with tests and documentation (README, `docs/`) where relevant.
3. Make sure `docker build .` succeeds.
4. Open a pull request describing **what** changed and **why**; link the related issue.

By contributing you agree that your contribution is licensed under the [AGPL-3.0](LICENSE).
