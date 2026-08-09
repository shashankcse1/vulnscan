# Security policy

## Supported versions

| Version | Supported |
|---------|-----------|
| `0.1.x` / `main` / active feature branches | Yes |
| Older unpublished snapshots | Best effort |

## Reporting a vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Preferred reporting paths (in order):

1. **GitHub Security Advisories** (private):  
   https://github.com/shashankcse1/vulnscan/security/advisories/new
2. If advisories are unavailable, open a **private** contact with the repository maintainers and mark the subject clearly as `SECURITY`.

Please include:

- Affected component (module, endpoint, or scanner)
- VulnScan version / commit SHA
- Reproduction steps (PoC limited to the minimum needed to demonstrate impact)
- Impact assessment (auth bypass, injection, SSRF, secret leak, etc.)
- Whether the issue is already public elsewhere

## What to expect

- Acknowledgement when maintainers can triage the report
- An initial assessment and, when confirmed, a fix or mitigation plan
- Coordinated disclosure: please allow reasonable time for a patch before public discussion

We may ask for more detail or a sanitized fixture. Do not send production secrets, customer data, or live exploit chains against systems you do not own.

## Scope notes

In scope examples:

- Authn/authz bypass around API keys, OIDC/SAML, or tenant isolation
- SSRF / path traversal / secret persistence issues in the control plane
- Unsafe defaults that break the documented `prod` security bar

Out of scope / expected limitations (see README and `docs/DESIGN.md`):

- Absence of optional external scanners when not installed
- Lite / dry-run continuity cues that intentionally do not claim SaaS or notified-body products
- Issues that require misconfigured deployments ignoring documented production requirements (`VULNSCAN_API_KEY` / OIDC, path allowlists, etc.)

## Safe harbor

Security research against **your own** local or authorized VulnScan deployments for the purpose of reporting issues to this project is welcome, provided you:

- Avoid privacy violations and service degradation of third parties
- Do not access data that is not yours
- Report findings promptly through the channels above

## Security defaults (operators)

Production deployments should set:

- `SPRING_PROFILES_ACTIVE=prod`
- `VULNSCAN_API_KEY` and/or OIDC/SAML
- `VULNSCAN_ALLOWED_PATHS`
- PostgreSQL + Flyway (not H2)

See README **Production** and `docs/REFERENCE_DEPLOY.md`.
