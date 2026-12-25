# Security Policy

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting
("Security" → "Report a vulnerability") for this repository.

Please include affected version, impact and steps to reproduce. You will get an initial answer
within 3 working days.

## Supported versions

Only the latest minor release receives security fixes. Target: patch release **within 72 h** of a
confirmed critical vulnerability in Netventory or one of its dependencies.

## What we do to stay secure

- Daily CI run even without commits: `govulncheck`, `pnpm audit`, Trivy image scan (fails on HIGH/CRITICAL). The
  pinned PostgreSQL images are scanned as well; the run fails when a fix is available for the Kubernetes image.
- Renovate: security updates immediately, everything else weekly; GitHub Actions and base images pinned by digest.
- npm supply chain: lockfile with integrity hashes, install scripts disabled, 7-day minimum release age, no provenance downgrades.
- Release images: SBOM (SPDX), SLSA provenance, keyless cosign signature.
  Verify: `cosign verify ghcr.io/horizon-labs-hlabs/netventory:<version> --certificate-identity-regexp 'https://github.com/Horizon-Labs-hlabs/netventory/' --certificate-oidc-issuer https://token.actions.githubusercontent.com`
  Build provenance (releases after 0.11.1): `gh attestation verify oci://ghcr.io/horizon-labs-hlabs/netventory:<version> --repo Horizon-Labs-hlabs/netventory`

Details of the security architecture: [docs/security.md](docs/security.md).
