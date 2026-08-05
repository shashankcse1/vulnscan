#!/usr/bin/env bash
# Wave 144 — CVD / vulnerability reporter intake lite (CRA Art.14 public form API)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 144 CVD reporter intake → ${BASE} =="

echo "-- Public report meta (no API key)"
curl -sS "${BASE}/api/v1/public/cra/report/meta" \
  | jq '{severities:(.intake.allowedSeverities//.allowedSeverities),products:(.intake.productsCount//.productsCount),policy:(.intake.policyLink//.policyLink),wave:(.intake.wave//.wave)}' 2>/dev/null || true

echo "-- Public report dry-run"
curl -sS -X POST "${BASE}/api/v1/public/cra/report" \
  -H 'Content-Type: application/json' \
  -d '{"title":"Lab XSS via public form","description":"Reflected XSS in search","severity":"HIGH","reporterEmail":"reporter@example.invalid","dryRun":true}' \
  | jq '{dryRun:(.intake.dryRun//.dryRun),wouldCreate:(.intake.wouldCreate//.wouldCreate),cue:(.intake.cue//.cue)}' 2>/dev/null || true

echo "-- Public report live (opens CVD case)"
curl -sS -X POST "${BASE}/api/v1/public/cra/report" \
  -H 'Content-Type: application/json' \
  -d '{"title":"Live intake — parser overflow","description":"Heap corruption in CSV parser","cve":"CVE-2024-LAB-144","severity":"CRITICAL","reporterEmail":"live@example.invalid"}' \
  | jq '{created:(.intake.created//.created),caseId:(.intake.caseId//.caseId),status:(.intake.status//.status)}' 2>/dev/null || true

echo "-- Admin sync intake (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/cvd/intake/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{upserted:(.intake.upserted//.upserted),cue:(.intake.cue//.cue)}' 2>/dev/null || true

echo "-- Admin list intake"
curl -sS "${BASE}/api/v1/compliance/cvd/intake?limit=5" "${HDR[@]}" \
  | jq '{count:(.intake.count//.count),items:(.intake.items//.items//[])|map({title,status,caseId})}' 2>/dev/null || true

SUBMISSION_ID=$(curl -sS "${BASE}/api/v1/compliance/cvd/intake?status=RECEIVED&limit=1" "${HDR[@]}" \
  | jq -r '(.intake.items//.items//[])[0].id // empty' 2>/dev/null || true)

if [[ -n "${SUBMISSION_ID:-}" ]]; then
  echo "-- Admin accept submission ${SUBMISSION_ID}"
  curl -sS -X POST "${BASE}/api/v1/compliance/cvd/intake/${SUBMISSION_ID}/accept" "${HDR[@]}" \
    | jq '{accepted:(.intake.accepted//.accepted),caseId:(.intake.caseId//.caseId)}' 2>/dev/null || true
fi

echo "OK — Wave 144 CVD reporter intake lite (not bug-bounty platform / not HackerOne / not email MTA)"
echo "UI: Settings → Sync CVD intake / Preview report meta"
