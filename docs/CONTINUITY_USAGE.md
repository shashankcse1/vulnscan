# Continuity phases — usage guide

Post-catalog continuity packs (Phases 17–24) deepen EU evidence and control-plane cues. The enhancement catalog (**8000** items) is already complete; these packs add APIs, evidence boards, CI gate aliases, UI deepen actions, and demos.

Hard skips remain unchanged (live authority filing, HSM/eIDAS/Rekor products, SaaS pixel-parity, SOAR).

## Prerequisites

```bash
export JAVA_HOME=$(/usr/libexec/java_home -v 17 2>/dev/null || echo /opt/homebrew/opt/openjdk@17)
export VULNSCAN_URL="${VULNSCAN_URL:-http://localhost:8080}"
export VULNSCAN_API_KEY="${VULNSCAN_API_KEY:-change-me}"

# Start server (separate terminal)
mvn -pl vulnscan-server spring-boot:run
```

Optional: rebuild UI into server static assets with `mvn -pl vulnscan-server -DskipUi=false package`.

## Phase map

| Phase | Waves | Theme | Gate `failOn` | Demo |
|------:|-------|-------|---------------|------|
| 17 | 1304–1317 | Evaluator / buyer pack | `EVAL`,`BUYER` | `samples/poc/wave1304-1317-enhancement-eval-buyer-phase17-demo.sh` |
| 18 | 1318–1331 | NIS2 entity continuity | `CLASSIF`,`ART23`,`CSIRT`,`XBORDER` | `samples/poc/wave1318-1331-nis2-entity-continuity-phase18-demo.sh` |
| 19 | 1332–1345 | DORA ICT continuity | `ICTREG`,`TPP`,`MAJOR`,`RESIL` | `samples/poc/wave1332-1345-dora-ict-continuity-phase19-demo.sh` |
| 20 | 1346–1359 | Sovereign / residency continuity | `LOCALITY`,`SCHREMS`,`EGRESS`,`OFFFEED` | `samples/poc/wave1346-1359-sovereign-continuity-phase20-demo.sh` |
| 21 | 1360–1373 | ASPM finding lifecycle | `TRIAGE`,`DEDUPE`,`OWNR`,`FSLA` | `samples/poc/wave1360-1373-aspm-finding-lifecycle-phase21-demo.sh` |
| 22 | 1374–1387 | SBOM / VEX continuity | `BOMINV`,`VDR`,`CSAF`,`CELIC` | `samples/poc/wave1374-1387-sbom-vex-continuity-phase22-demo.sh` |
| 23 | 1388–1401 | Supply-chain continuity | `GUAC`,`BLAST`,`ALLSTAR`,`ZIZMOR` | `samples/poc/wave1388-1401-supply-chain-continuity-phase23-demo.sh` |
| 24 | 1402–1415 | CSPM / KSPM continuity | `SCOUT`,`STEAM`,`TOXIC`,`ADMITR` | `samples/poc/wave1402-1415-cspm-kspm-continuity-phase24-demo.sh` |
| 25 | 1416–1429 | Runtime / CDR continuity | `WAZUH`,`OSQUERY`,`ATTCK`,`DRIFT` | `samples/poc/wave1416-1429-runtime-cdr-continuity-phase25-demo.sh` |

API gate wave remains **530** for all packs (CI heuristic envelope).

## Run a pack demo

```bash
chmod +x samples/poc/wave1402-1415-cspm-kspm-continuity-phase24-demo.sh
./samples/poc/wave1402-1415-cspm-kspm-continuity-phase24-demo.sh
```

Each script posts dry-run endpoints, then evaluates the EU evidence gap gate with that pack’s `failOn` aliases.

## Manual gate check (example — Phase 24)

```bash
curl -sS -X POST "${VULNSCAN_URL}/api/v1/compliance/eu/evidence-gap-gate/evaluate" \
  -H "X-API-Key: ${VULNSCAN_API_KEY}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["SCOUT","STEAM","TOXIC","ADMITR"],"maxGaps":999,"dryRun":true,"maxCspmKspmFails":999,"minCspmKspmSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}'
```

## UI

Open **EU Compliance** (`/eu-compliance`). Continuity actions appear as deepen buttons (deepen25–deepen32) for boards and gates.

## Catalog (already complete)

- Master index: `docs/ENHANCEMENTS_ALL.md`
- Progress: `docs/ENHANCEMENTS_PROGRESS.json` (`nextDedicatedE` > 8000)
- Deploy notes: `docs/REFERENCE_DEPLOY.md`
- Design wave log: `docs/DESIGN.md`

```bash
curl -sS -X POST "${VULNSCAN_URL}/api/v1/enhancements/catalog/sync" \
  -H "X-API-Key: ${VULNSCAN_API_KEY}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true}' | jq .
```

## Verify a pack in CI/local tests

```bash
export JAVA_HOME=/opt/homebrew/opt/openjdk@17
mvn -pl vulnscan-server -am test \
  -Dtest=Wave14021415CspmKspmContinuityPhase24ApiTest \
  -Dsurefire.failIfNoSpecifiedTests=false -o
```

Replace the test class name for other phases (`Wave1304…` through `Wave1402…`).
