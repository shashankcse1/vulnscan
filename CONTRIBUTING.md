# Contributing to VulnScan

Thanks for helping improve VulnScan. This guide covers how to develop, test, and submit changes.

Please also read the [Code of Conduct](CODE_OF_CONDUCT.md) and [Security policy](SECURITY.md).

## Prerequisites

- **Java 17** (`JAVA_HOME` pointing at JDK 17)
- **Maven 3.9+**
- **Node.js 20+** (only if rebuilding the UI)
- Optional scanners on `PATH` for richer scans (Trivy, Semgrep, Gitleaks, osv-scanner, etc.)

```bash
export JAVA_HOME=$(/usr/libexec/java_home -v 17 2>/dev/null || echo /opt/homebrew/opt/openjdk@17)
```

## Quick local setup

```bash
git clone https://github.com/shashankcse1/vulnscan.git
cd vulnscan
git checkout -b feature/your-change

# Build + tests (uses committed static UI)
mvn -q verify

# Run API + UI
export VULNSCAN_API_KEY='change-me'
mvn -pl vulnscan-server spring-boot:run
# open http://localhost:8080/ — set API key under Settings
```

Rebuild the SPA into server static assets when you change `vulnscan-ui/`:

```bash
mvn -pl vulnscan-server -DskipUi=false package
```

## Project layout

| Path | Role |
|------|------|
| `vulnscan-core` | Domain, JPA entities, SPI |
| `vulnscan-engine` | Scanners, correlation, compliance/continuity services |
| `vulnscan-server` | REST API + Spring Boot app |
| `vulnscan-cli` | Spring Shell CLI |
| `vulnscan-ui` | React (Vite) dashboard |
| `docs/` | Design, deploy, continuity usage |
| `samples/poc/` | Demo scripts |

Continuity pack usage: [`docs/CONTINUITY_USAGE.md`](docs/CONTINUITY_USAGE.md).

## Development guidelines

- Prefer small, focused PRs with a clear “why”.
- Match existing patterns: `dryRun` default **true**, LinkedHashMap API envelopes, honest-gap cues for lite packs.
- Do **not** commit secrets (`.env`, `deploy/keycloak/.env.sso`, API keys, tokens).
- Do **not** add exploit PoCs, malware, or live attack tooling.
- Keep hard skips honest (no claiming live authority filing, HSM/eIDAS/Rekor products, or commercial CNAPP SaaS pixel-parity).
- Update docs/demos when you add APIs or gate aliases (`docs/DESIGN.md`, `docs/REFERENCE_DEPLOY.md`, `samples/poc/`).

## Testing

```bash
# Targeted server API test
mvn -pl vulnscan-server -am test \
  -Dtest=Wave14021415CspmKspmContinuityPhase24ApiTest \
  -Dsurefire.failIfNoSpecifiedTests=false

# Module / full suite
mvn -pl vulnscan-engine,vulnscan-server -am test
mvn -q verify
```

For offline/air-gap style runs, `-o` is fine when the local Maven cache is warm.

## Pull requests

1. Branch from `main` (or the active feature branch maintainers specify).
2. Keep commits readable; squash locally if the history is noisy.
3. Fill out the [pull request template](.github/PULL_REQUEST_TEMPLATE.md).
4. Link related issues.
5. Ensure tests you touch (or add) pass locally.
6. Be ready for review feedback; reply or push follow-ups on the same PR.

### Commit message style

Short imperative summary (what/why), optional body:

```text
Add NIS2 Art.23 SLA heatmap dry-run cues.

Keeps dryRun default true and documents the CLASSIF gate alias.
```

## Issues

Use the issue templates under [`.github/ISSUE_TEMPLATE/`](.github/ISSUE_TEMPLATE/) for bugs and features. Security vulnerabilities must follow [SECURITY.md](SECURITY.md) — do not file them as public issues.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
