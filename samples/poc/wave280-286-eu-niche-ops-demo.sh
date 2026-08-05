#!/usr/bin/env bash
# Waves 280–286 — EU niche capability pack (CRA CVD status, DORA concentration, counsel gap-brief,
# QES DoC attach, support-period ICS, NIS2 entity registry, capsule custody)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Waves 280–286 EU niche ops → ${BASE} =="

echo "-- Wave 280: CVD reporter submit + public status"
TOKEN=$(curl -sS -X POST "${BASE}/api/v1/public/cra/report" \
  -H 'Content-Type: application/json' \
  -d '{"title":"Demo XSS","description":"Reflected XSS in search","severity":"HIGH","reporterEmail":"demo@example.invalid"}' \
  | jq -r '.intake.trackingToken // empty' 2>/dev/null || true)
if [[ -n "${TOKEN:-}" ]]; then
  curl -sS "${BASE}/api/v1/public/cra/report/status?token=${TOKEN}" \
    | jq '{status:(.intake.status//.status),remoteId:(.intake.remoteId//.remoteId),wave:(.intake.wave//.wave)}' 2>/dev/null || true
fi

echo "-- Wave 281: DORA RoI sync + concentration board"
curl -sS -X POST "${BASE}/api/v1/compliance/dora/roi/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' >/dev/null 2>&1 || true
curl -sS "${BASE}/api/v1/compliance/dora/roi/concentration" "${HDR[@]}" \
  | jq '{providers:(.doraRoi.providers//.providers)|length,top:(.doraRoi.providers//.providers//[])[0].providerName,wave:(.doraRoi.wave//.wave)}' 2>/dev/null || true

echo "-- Wave 282: Counsel gap-brief"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/counsel-pack/gap-brief" "${HDR[@]}" \
  | jq '{gapCount:(.euCounselPack.gapCount//.gapCount),disclaimer:(.euCounselPack.disclaimer//.disclaimer),wave:(.euCounselPack.wave//.wave)}' 2>/dev/null || true

echo "-- Wave 283: QES handoff prepare (DoC attach cues)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/qes-handoff/prepare" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true}' \
  | jq '{docCue:(.euQesHandoff.docCue//.docCue),docExportHash:(.euQesHandoff.docExportHash//.docExportHash),wouldAttach:(.euQesHandoff.wouldAttach//.wouldAttach)}' 2>/dev/null || true

echo "-- Wave 284: CRA transparency sync + support-period ICS"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/transparency/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' >/dev/null 2>&1 || true
curl -sS "${BASE}/api/v1/public/cra/support-periods.ics" \
  | head -n 5 2>/dev/null || true
curl -sS "${BASE}/api/v1/public/cra/security.txt" \
  | grep -E 'Calendar:' 2>/dev/null || true

echo "-- Wave 285: NIS2 entity registry"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/entities/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{entities:(.nis2Entities.entitiesUpserted//.entitiesUpserted),wave:(.nis2Entities.wave//.wave)}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/nis2/entities/summary" "${HDR[@]}" \
  | jq '{essential:(.nis2Entities.essential//.essential),important:(.nis2Entities.important//.important)}' 2>/dev/null || true

echo "-- Wave 286: Capsule seal + verify-batch + custody"
curl -sS -X POST "${BASE}/api/v1/compliance/capsules/keys/ensure" "${HDR[@]}" >/dev/null 2>&1 || true
CAP_ID=$(curl -sS -X POST "${BASE}/api/v1/compliance/capsules/seal" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"capsuleType":"EU_READINESS","dryRun":false}' \
  | jq -r '.capsules.id // empty' 2>/dev/null || true)
if [[ -n "${CAP_ID:-}" ]]; then
  curl -sS -X POST "${BASE}/api/v1/compliance/capsules/verify-batch" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"ids\":[\"${CAP_ID}\"]}" \
    | jq '{passCount:(.capsules.passCount//.passCount),wave:(.capsules.wave//.wave)}' 2>/dev/null || true
  curl -sS "${BASE}/api/v1/compliance/capsules/${CAP_ID}/custody" "${HDR[@]}" \
    | jq '{steps:(.capsules.steps//.steps)|map(.phase),wave:(.capsules.wave//.wave)}' 2>/dev/null || true
fi

echo "-- HonestGaps (sample codes)"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "CVD_REPORTER_STATUS_LITE" or . == "CAPSULE_CUSTODY_LITE" or . == "NIS2_ENTITY_REGISTRY_LITE"))' 2>/dev/null || true

echo "OK — Waves 280–286 EU niche capability pack (not ENISA filing / not eIDAS / not notified-body)"
