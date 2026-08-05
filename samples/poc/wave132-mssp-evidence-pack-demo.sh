#!/usr/bin/env bash
# Wave 132 — MSSP multi-tenant evidence pack export lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 132 MSSP evidence pack → ${BASE} =="

echo "-- Sync MSSP customers (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/mssp/customers/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{upserted:(.mssp.upserted//.upserted),cue:(.mssp.cue//.cue)}' 2>/dev/null || true

echo "-- Customers"
curl -sS "${BASE}/api/v1/mssp/customers?q=acme" "${HDR[@]}" \
  | jq '{count:(.mssp.count//.count),items:(.mssp.items//.items//[])|map({remoteId,name,tier,customerTenantId,status})}' 2>/dev/null || true

CUSTOMER_ID=$(curl -sS "${BASE}/api/v1/mssp/customers?q=acme-bank&limit=1" "${HDR[@]}" \
  | jq -r '(.mssp.items//.items//[])[0].id // empty' 2>/dev/null || true)

if [[ -n "${CUSTOMER_ID:-}" ]]; then
  echo "-- Bind customer + generate FULL pack"
  curl -sS -X POST "${BASE}/api/v1/mssp/customers/${CUSTOMER_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name:(.mssp.name//.name),bound:(.mssp.bound//.bound),applicationId:(.mssp.applicationId//.applicationId)}' 2>/dev/null || true
  curl -sS -X POST "${BASE}/api/v1/mssp/packs/generate" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"customerId\":\"${CUSTOMER_ID}\",\"packType\":\"FULL\",\"dryRun\":false}" \
    | jq '{generated:(.mssp.generated//.generated),packType:(.mssp.packType//.packType),cue:(.mssp.cue//.cue)}' 2>/dev/null || true
fi

PACK_ID=$(curl -sS "${BASE}/api/v1/mssp/packs?limit=1" "${HDR[@]}" \
  | jq -r '(.mssp.items//.items//[])[0].id // empty' 2>/dev/null || true)

if [[ -n "${PACK_ID:-}" ]]; then
  echo "-- Export + deliver (dry-run)"
  curl -sS "${BASE}/api/v1/mssp/packs/${PACK_ID}/export" "${HDR[@]}" \
    | jq '{status:(.mssp.status//.status),artifactCount:(.mssp.artifactCount//.artifactCount),export:(.mssp.export//.export//{}|{wave,packType,artifactCount,customer:(.customer//{}|{remoteId,name})})}' 2>/dev/null || true
  curl -sS -X POST "${BASE}/api/v1/mssp/packs/${PACK_ID}/deliver" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"dryRun":true}' \
    | jq '{dryRun:(.mssp.dryRun//.dryRun),cue:(.mssp.cue//.cue)}' 2>/dev/null || true
fi

echo "-- Pull-mapped + readiness + summary"
curl -sS -X POST "${BASE}/api/v1/mssp/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{packsGenerated:(.mssp.packsGenerated//.packsGenerated),readiness:(.mssp.readiness//.readiness//{}|{scorePercent,customersActive})}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/mssp/readiness" "${HDR[@]}" \
  | jq '{scorePercent:(.mssp.scorePercent//.scorePercent),customersActive:(.mssp.customersActive//.customersActive),packsReady:(.mssp.packsReady//.packsReady),cue:(.mssp.cue//.cue)}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/mssp/customers/summary" "${HDR[@]}" \
  | jq '{customers:(.mssp.customers//.customers),packsReady:(.mssp.packsReady//.packsReady),wave:(.mssp.wave//.wave)}' 2>/dev/null || true

echo "OK — Wave 132 MSSP evidence pack export lite (not full MSSP portal SaaS / not encrypted per-tenant SaaS isolation product)"
echo "UI: Settings → Sync MSSP customers / Generate MSSP pack"
