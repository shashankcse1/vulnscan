#!/usr/bin/env bash
# Wave 150 — NIS2 competent-authority notification pack lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 150 NIS2 authority notification pack → ${BASE} =="

echo "-- Sync authority packs (forceSeed + ensure incidents)"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/authority-packs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{upserted:(.authorityPack.upserted//.upserted),incidentsEnsured:(.authorityPack.incidentsEnsured//.incidentsEnsured),cue:(.authorityPack.cue//.cue)}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/nis2/authority-packs/summary" "${HDR[@]}" \
  | jq '{packs:(.authorityPack.packs//.packs),ready:(.authorityPack.ready//.ready),incidents:(.authorityPack.incidents//.incidents),wave:(.authorityPack.wave//.wave)}' 2>/dev/null || true

INCIDENT_ID=$(curl -sS "${BASE}/api/v1/compliance/nis2/incidents?limit=1" "${HDR[@]}" \
  | jq -r '(.nis2.items//.items//[])[0].id // empty' 2>/dev/null || true)

if [[ -n "${INCIDENT_ID:-}" ]]; then
  echo "-- Generate FULL authority pack for incident"
  curl -sS -X POST "${BASE}/api/v1/compliance/nis2/authority-packs/generate" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"incidentId\":\"${INCIDENT_ID}\",\"packType\":\"FULL\",\"dryRun\":false}" \
    | jq '{generated:(.authorityPack.generated//.generated),packType:(.authorityPack.packType//.packType),cue:(.authorityPack.cue//.cue)}' 2>/dev/null || true
fi

PACK_ID=$(curl -sS "${BASE}/api/v1/compliance/nis2/authority-packs?status=READY&limit=1" "${HDR[@]}" \
  | jq -r '(.authorityPack.items//.items//[])[0].id // empty' 2>/dev/null || true)

if [[ -n "${PACK_ID:-}" ]]; then
  echo "-- Export + deliver (dry-run)"
  curl -sS "${BASE}/api/v1/compliance/nis2/authority-packs/${PACK_ID}/export" "${HDR[@]}" \
    | jq '{status:(.authorityPack.status//.status),memberState:(.authorityPack.memberState//.memberState),payload:(.authorityPack.payload//.payload//{}|{wave,packType,notLiveFiling,authorityName,artifactCount})}' 2>/dev/null || true
  curl -sS -X POST "${BASE}/api/v1/compliance/nis2/authority-packs/${PACK_ID}/deliver" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"dryRun":true}' \
    | jq '{dryRun:(.authorityPack.dryRun//.dryRun),cue:(.authorityPack.cue//.cue)}' 2>/dev/null || true
fi

echo "-- Pull-mapped + readiness"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/authority-packs/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{packsGenerated:(.authorityPack.packsGenerated//.packsGenerated),readiness:(.authorityPack.readiness//.readiness//{}|{scorePercent,openIncidents})}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/nis2/authority-packs/readiness" "${HDR[@]}" \
  | jq '{scorePercent:(.authorityPack.scorePercent//.scorePercent),openIncidents:(.authorityPack.openIncidents//.openIncidents),packsReady:(.authorityPack.packsReady//.packsReady),cue:(.authorityPack.cue//.cue)}' 2>/dev/null || true

echo "OK — Wave 150 NIS2 authority notification pack lite (not national CSIRT portal SaaS / not live ENISA/CSIRT filing / not ServiceNow SecOps)"
echo "UI: Settings → Sync NIS2 authority packs / Generate NIS2 authority pack"
