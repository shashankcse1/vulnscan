#!/usr/bin/env bash
# Wave 152 — DORA RoI supervisory export pack deepen lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 152 DORA supervisory export pack → ${BASE} =="

echo "-- Sync supervisory packs (forceSeed + ensure RoI entries)"
curl -sS -X POST "${BASE}/api/v1/compliance/dora/supervisory-packs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{upserted:(.doraSupervisory.upserted//.upserted),entriesEnsured:(.doraSupervisory.entriesEnsured//.entriesEnsured),cue:(.doraSupervisory.cue//.cue)}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/dora/supervisory-packs/summary" "${HDR[@]}" \
  | jq '{packs:(.doraSupervisory.packs//.packs),ready:(.doraSupervisory.ready//.ready),roiEntries:(.doraSupervisory.roiEntries//.roiEntries),wave:(.doraSupervisory.wave//.wave)}' 2>/dev/null || true

echo "-- Generate FULL supervisory pack"
curl -sS -X POST "${BASE}/api/v1/compliance/dora/supervisory-packs/generate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"packType":"FULL","dryRun":false}' \
  | jq '{generated:(.doraSupervisory.generated//.generated),packType:(.doraSupervisory.packType//.packType),cue:(.doraSupervisory.cue//.cue)}' 2>/dev/null || true

PACK_ID=$(curl -sS "${BASE}/api/v1/compliance/dora/supervisory-packs?status=READY&limit=1" "${HDR[@]}" \
  | jq -r '(.doraSupervisory.items//.items//[])[0].id // empty' 2>/dev/null || true)

if [[ -n "${PACK_ID:-}" ]]; then
  echo "-- Export + deliver (dry-run)"
  curl -sS "${BASE}/api/v1/compliance/dora/supervisory-packs/${PACK_ID}/export" "${HDR[@]}" \
    | jq '{status:(.doraSupervisory.status//.status),memberState:(.doraSupervisory.memberState//.memberState),payload:(.doraSupervisory.payload//.payload//{}|{wave,packType,notLiveFiling,authorityName,artifactCount,entryCount})}' 2>/dev/null || true
  curl -sS -X POST "${BASE}/api/v1/compliance/dora/supervisory-packs/${PACK_ID}/deliver" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"dryRun":true}' \
    | jq '{dryRun:(.doraSupervisory.dryRun//.dryRun),cue:(.doraSupervisory.cue//.cue)}' 2>/dev/null || true
  echo "-- Seal (dry-run via Wave 137 DORA capsule)"
  curl -sS -X POST "${BASE}/api/v1/compliance/dora/supervisory-packs/seal" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"packId\":\"${PACK_ID}\",\"dryRun\":true}" \
    | jq '{dryRun:(.doraSupervisory.dryRun//.dryRun),wouldSeal:(.doraSupervisory.wouldSeal//.wouldSeal),skipped:(.doraSupervisory.skipped//.skipped)}' 2>/dev/null || true
fi

echo "-- Pull-mapped + readiness"
curl -sS -X POST "${BASE}/api/v1/compliance/dora/supervisory-packs/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{packsGenerated:(.doraSupervisory.packsGenerated//.packsGenerated),readiness:(.doraSupervisory.readiness//.readiness//{}|{scorePercent,roiEntries,gapCount})}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/dora/supervisory-packs/readiness" "${HDR[@]}" \
  | jq '{scorePercent:(.doraSupervisory.scorePercent//.scorePercent),roiEntries:(.doraSupervisory.roiEntries//.roiEntries),packsReady:(.doraSupervisory.packsReady//.packsReady),cue:(.doraSupervisory.cue//.cue)}' 2>/dev/null || true

echo "OK — Wave 152 DORA RoI supervisory export pack lite (not ESMA/ECB live filing SaaS / not full RTS spreadsheet product)"
echo "UI: Settings → Sync DORA supervisory packs / Generate DORA supervisory pack"
