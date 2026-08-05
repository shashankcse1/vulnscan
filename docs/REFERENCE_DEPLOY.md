# Reference deployment acceptance

Reproducible kits under `samples/reference/{manufacturer,mssp,dora-fi}/` for the EU sovereign leadership proof board (Waves 203–279).

## Prerequisites

- VulnScan server running with API key auth
- Optional: `VULNSCAN_TENANT_KEK` (Base64 32-byte) for MSSP envelope demos
- Air-gap mode recommended (`vulnscan.air-gap=true`)

## Run

```bash
export VULNSCAN_URL=http://localhost:8080 VULNSCAN_API_KEY=...
./samples/reference/manufacturer/golden-path.sh
# includes: article hash sync · air-gap trust pin/receipt · 8-step path · isolation · acceptance · share · week-ops-close
# offline capsule verify: ./samples/poc/capsule-verify.sh --local export.json  (needs cryptography)
./samples/reference/mssp/golden-path.sh
./samples/reference/dora-fi/golden-path.sh
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"role":"manufacturer"}' \
  "$VULNSCAN_URL/api/v1/compliance/eu/path/week-ops-close" | jq '.euPath|{wave,shareWave,skipAcceptance,pass,path}'
# optional live close (persists isolation + acceptance + share):
# curl ... -d '{"dryRun":false,"role":"manufacturer"}' .../week-ops-close
curl -sS -H "X-API-Key: $VULNSCAN_API_KEY" "$VULNSCAN_URL/api/v1/compliance/eu/proof" \
  | jq '.euProof|{wave,lastCloseShare,counselPackHref,offlineVerifyCue}'
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"dryRun":true}' \
  "$VULNSCAN_URL/api/v1/compliance/eu/path/weekly-digest" | jq '.euPath|{wave,weekOpsCloseHint,narrative}'
curl -sS -H "X-API-Key: $VULNSCAN_API_KEY" "$VULNSCAN_URL/api/v1/compliance/eu/proof" | jq .euProof
```

Acceptance API (Wave 213):

```bash
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"role":"manufacturer","runIsolationDrill":true}' \
  "$VULNSCAN_URL/api/v1/compliance/eu/proof/reference-acceptance" | jq .euProof
```

Evaluator share pack (Wave 220):

```bash
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"role":"manufacturer","runIsolationDrill":false}' \
  "$VULNSCAN_URL/api/v1/compliance/eu/proof/evaluator-share" | jq .euProof
```

## Acceptance thresholds

See each role’s `expected-thresholds.json`:

| Metric | Manufacturer | MSSP | DORA FI |
|--------|--------------|------|---------|
| Min grade | C | C | B |
| Min score % | 70 | 70 | 80 |
| Max article gaps | 3 | 4 | 2 |
| Air-gap freshness | GREEN | GREEN | GREEN |
| Path completion % | 100 | ≥83 | 100 |
| MSSP isolation | pass | pass | pass |
| Min bindings hashed | 1 | 1 | 1 |
| Portal customers | — | ≥1 | — |
| Require acceptance fresh | yes (≤168h) | yes (≤168h) | yes (≤168h) |
| Require air-gap receipt | yes | — | — |

## Threshold gate (Wave 239)

```bash
curl -sS -H "X-API-Key: $VULNSCAN_API_KEY" \
  "$VULNSCAN_URL/api/v1/compliance/eu/proof/gate?role=manufacturer" | jq .euProof
```

Roles: `manufacturer` | `mssp` | `dora-fi`. Failures list which checks missed acceptance. First acceptance bootstraps when none exists yet.

## QES handoff curls (Wave 214 / proof board)

```bash
# Prepare → mark sent → record return (returnedHash defaults to capsuleHash)
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"dryRun":false}' "$VULNSCAN_URL/api/v1/compliance/eu/qes-handoff/prepare" | jq .euQesHandoff
ID=$(curl -sS -H "X-API-Key: $VULNSCAN_API_KEY" "$VULNSCAN_URL/api/v1/compliance/eu/qes-handoff?limit=1" \
  | jq -r '.euQesHandoff.items[0].id // empty')
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' -d '{}' \
  "$VULNSCAN_URL/api/v1/compliance/eu/qes-handoff/${ID}/mark-sent" | jq .euQesHandoff
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' -d '{}' \
  "$VULNSCAN_URL/api/v1/compliance/eu/qes-handoff/${ID}/return" | jq .euQesHandoff
# Proof board surfaces the latest pack:
curl -sS -H "X-API-Key: $VULNSCAN_API_KEY" "$VULNSCAN_URL/api/v1/compliance/eu/proof" \
  | jq '.euProof|{qesReturn,airGapReceipt,acceptanceOpen}'
```

## Week-ops close (Wave 256)

```bash
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"role":"manufacturer"}' \
  "$VULNSCAN_URL/api/v1/compliance/eu/path/week-ops-close" | jq .euPath
```

## Closeout loops (Waves 214–223)

| Wave | Kit / API |
|------|-----------|
| 214 | QES `POST …/qes-handoff/{id}/mark-sent` → `…/return` |
| 215 | Offline PEM: `./samples/poc/capsule-verify.sh` |
| 216 | Gate `minBindingsHashed` / `requirePortalCustomers` |
| 217–229 | Week-ops isolation + acceptance freshness |
| 218 | Role kits at manufacturer thickness |
| 219 | `samples/reference/airgap-dual-host/run-dual-host.sh` |
| 220–227 | Evaluator share + `GET …/evaluator-shares` |
| 224 | `samples/reference/mssp/scoped-identity.sh` |
| 228 | `GET /path/status?role=mssp\|dora-fi` next-action cues |
| 231–237 | Journey role UI · proof acceptance freshness · MSSP fail-closed · `--local` verify · kit parity · share QES/receipt · HonestGaps |
| 238–244 | Share history detail · gate acceptance freshness · week-ops QES/share · Settings `--local` tip · deepen VIII · kit parity · docs/demo |
| 245–251 | Share wave unify · proof QES/receipt · gate UI · share age · week-ops ages · journey counsel/QES · docs/demo |
| 252–258 | Acceptance refresh · ops wave labels · proof QES actions · MSSP drill age · week-ops close · threshold parity · docs |
| 259–265 | Live close UI · acceptance dedupe · proof counsel/--local · gate failures export · close path echo · digest close cue · docs |
| 266–272 | Live close API · skipAcceptance history · close reload/deepen · proof subtitle/clipboard · continuous digest hint · kit Wave 264 labels · docs |
| 273–279 | Path-complete → week-ops-close · digest weekOpsCloseHint · proof-page close · durable lastCloseShare · copy/preview polish · kit envelope · docs |
| 280–286 | CVD reporter status · DORA concentration · counsel gap-brief · QES DoC attach · support-period ICS · NIS2 entity registry · capsule custody |
| 287–293 | Counsel i18n · NIS2 Art.21 measures · DORA TLPT/ICT-incident · CRA product-line rollup · week-ops close preview · entity×measures coverage · HonestGaps |
| 294–300 | Kubescape/KICS/Gatekeeper evaluate lite · Falco NIS2 early-warning · CRA SBOM freshness gate · Cosign DoC bind · HonestGaps · OSS vs Wiz/Falcon niche |
| 301–307 | Prowler evaluate · Prowler→DORA concentration · SARIF merge board + EU tags · sovereign offline pack · EU evidence CI gate · HonestGaps |
| 308–314 | Prowler→Art.21 · SARIF counsel/authority excerpt · GitLab EU gate + SARIF EU tags · Trivy/Grype evaluate · portal SBOM freshness · week-ops digest embeds · HonestGaps |
| 315–321 | Checkov/Semgrep→Art.13 · kube-bench→Art.21 · evidence-gate SARIF tags · Cosign/Syft attest · SARIF DefectDojo + MSSP counsel share · HonestGaps |
| 322–328 | Trivy/Grype→Art.20 · Gatekeeper/Kyverno→Art.21 · Hadolint/Dockle→Art.13 · HonestGaps |

```bash
./samples/poc/wave214-223-eu-leadership-closeout-demo.sh
./samples/poc/wave224-230-eu-leadership-polish-demo.sh
./samples/poc/wave231-237-eu-leadership-hardening-demo.sh
./samples/poc/wave238-244-eu-leadership-polish-demo.sh
./samples/poc/wave245-251-eu-leadership-polish-demo.sh
./samples/poc/wave252-258-eu-leadership-polish-demo.sh
./samples/poc/wave259-265-eu-leadership-polish-demo.sh
./samples/poc/wave266-272-eu-leadership-polish-demo.sh
./samples/poc/wave273-279-eu-leadership-polish-demo.sh
./samples/poc/wave280-286-eu-niche-ops-demo.sh
./samples/poc/wave287-293-eu-niche-leadership-demo.sh
./samples/poc/wave294-300-eu-oss-bridge-demo.sh
./samples/poc/wave301-307-eu-oss-evidence-bridge-demo.sh
./samples/poc/wave308-314-eu-oss-evidence-deepen-demo.sh
./samples/poc/wave315-321-eu-oss-evidence-deepen2-demo.sh
./samples/poc/wave322-328-eu-oss-evidence-deepen3-demo.sh
./samples/poc/wave329-335-eu-oss-evidence-deepen4-demo.sh
```

## OSS vs Wiz/Falcon niche

VulnScan orchestrates OSS sensors (Trivy, Grype, Semgrep, Kubescape, KICS, Gatekeeper/Kyverno, Falco, Syft, Cosign) into EU evidence (CRA/NIS2/DORA) — **not** Wiz/Falcon/Prisma CNAPP SaaS pixel parity. Evaluate-lite endpoints produce catalog-heuristic findings and evidence cues for dossiers and authority packs without requiring live cluster scans, admission webhooks, or national CSIRT portals.

## EU OSS bridge pack (Waves 294–300)

Operator demo for Kubescape/KICS/Gatekeeper evaluate lite, Falco NIS2 early-warning, CRA SBOM freshness gate, and Cosign DoC bind:

```bash
./samples/poc/wave294-300-eu-oss-bridge-demo.sh
```

Hard skips unchanged: ENISA live filing, eIDAS/HSM/Rekor, Wiz/Falcon SaaS clone, cloud snapshot create, SOAR.

## EU OSS evidence bridge pack (Waves 301–307)

```bash
./samples/poc/wave301-307-eu-oss-evidence-bridge-demo.sh
```

Prowler evaluate + DORA concentration bridge, SARIF merge board with EU article tags, sovereign Trivy/Grype+counsel offline pack, CRA/NIS2 evidence CI gate.

## EU OSS evidence deepen pack (Waves 308–314)

```bash
./samples/poc/wave308-314-eu-oss-evidence-deepen-demo.sh
```

Prowler→NIS2 Art.21 bridge, SARIF counsel/authority excerpts, GitLab EU evidence-gate sample + gate SARIF EU tags, Trivy/Grype evaluate lite, public portal SBOM freshness cue, week-ops digest SARIF/evidence-gate embeds.

## EU OSS evidence deepen II pack (Waves 315–321)

```bash
./samples/poc/wave315-321-eu-oss-evidence-deepen2-demo.sh
```

Checkov/Semgrep→CRA Art.13, kube-bench→NIS2 Art.21, evidence-gate SARIF tag dimension, Cosign/Syft evaluate + SBOM attest, SARIF DefectDojo-style export + MSSP counsel share.

## EU OSS evidence deepen III pack (Waves 322–328)

```bash
./samples/poc/wave322-328-eu-oss-evidence-deepen3-demo.sh
```

Trivy/Grype→CRA Art.20 SBOM obligations, Gatekeeper/Kyverno→NIS2 Art.21, Hadolint/Dockle→CRA Art.13 design tags.

## EU OSS evidence deepen IV pack (Waves 329–335)

```bash
./samples/poc/wave329-335-eu-oss-evidence-deepen4-demo.sh
```

Terrascan/tfsec/Gitleaks/TruffleHog→CRA Art.13, evidence-gate Art.20/SCA fail dimension, Nuclei→NIS2 Art.23 early-warning.

## EU niche ops (Waves 280–286)

Operator demo for CRA CVD tracking, DORA concentration board, counsel gap-brief, QES DoC attach cues, support-period ICS, NIS2 entity registry, and capsule custody chain:

```bash
./samples/poc/wave280-286-eu-niche-ops-demo.sh
```

## EU niche leadership (Waves 287–293)

Operator demo for counsel i18n, NIS2 Art.21 measures, DORA TLPT/ICT-incident packs, CRA product-line rollup, scheduled week-ops close preview, and entity×measures coverage:

```bash
./samples/poc/wave287-293-eu-niche-leadership-demo.sh
```

Hard skips unchanged: ENISA live filing, eIDAS/HSM/Rekor, notified-body, full MSSP SaaS/TDE, Wiz/Falcon SaaS, Gartner MQ, SOAR.

## Dual-host air-gap (Wave 219)

```bash
STAGING_URL=$VULNSCAN_URL ./samples/reference/airgap-dual-host/run-dual-host.sh
```

Non-allowlisted `keyId` must fail closed.

## Proof ops (Waves 204–207)

```bash
./samples/poc/wave204-208-eu-leadership-proof-ops-demo.sh
```

## Evaluator share-out (anonymized)

```bash
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" \
  "$VULNSCAN_URL/api/v1/compliance/eu/path/reference-export" | jq .euPath
```

Redacts tenant/org UUIDs and emails. Not a certification.

## GTM track (external)

Close one manufacturer, one MSSP, and one DORA entity design-partner; publish anonymized case studies from Wave 202/220 packs; counsel-review `policies/eu-counsel/`.

Hard skips remain: ENISA live filing, eIDAS/HSM/Rekor, notified-body product, full MSSP SaaS/TDE, Wiz/Falcon SaaS, Harbor blob daemon, Gartner MQ claims.
