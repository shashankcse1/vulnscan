#!/usr/bin/env bash
# Wave 127 — EU CRA / NIS2 product-security evidence pack lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 127 CRA/NIS2 evidence pack → ${BASE} =="

echo "-- Sync products + obligations (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/products/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/compliance/cra/obligations/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Products"
curl -sS "${BASE}/api/v1/compliance/cra/products?q=vulnscan" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,productType,status,supportPeriodEnd})}' 2>/dev/null || true

PRODUCT_ID=$(curl -sS "${BASE}/api/v1/compliance/cra/products?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${PRODUCT_ID:-}" ]]; then
  echo "-- Bind + evaluate + generate evidence pack"
  curl -sS -X POST "${BASE}/api/v1/compliance/cra/products/${PRODUCT_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
  curl -sS -X POST "${BASE}/api/v1/compliance/cra/obligations/evaluate" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"productId\":\"${PRODUCT_ID}\"}" \
    | jq '{evaluated,met,open,overdue,cue}' 2>/dev/null || true
  curl -sS -X POST "${BASE}/api/v1/compliance/cra/evidence-packs/generate" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"productId\":\"${PRODUCT_ID}\",\"packType\":\"AUDITOR\",\"dryRun\":false}" \
    | jq '{generated,packType,cue}' 2>/dev/null || true
fi

PACK_ID=$(curl -sS "${BASE}/api/v1/compliance/cra/evidence-packs?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${PACK_ID:-}" ]]; then
  echo "-- Export evidence pack"
  curl -sS "${BASE}/api/v1/compliance/cra/evidence-packs/${PACK_ID}/export" "${HDR[@]}" \
    | jq '{status,artifactCount,export:(.export//{}|{wave,packType,artifactCount,obligationSummary})}' 2>/dev/null || true
fi

echo "-- Readiness + summary"
curl -sS "${BASE}/api/v1/compliance/cra/readiness" "${HDR[@]}" \
  | jq '{scorePercent,obligationsTotal,obligationsMet,gapCount,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/cra/products/summary" "${HDR[@]}" \
  | jq '{products,obligations,obligationsOpen,obligationsMet,evidencePacks,cue}' 2>/dev/null || true

echo "OK — Wave 127 CRA/NIS2 evidence pack lite (not ENISA submission SaaS / full notified-body CRA / NIS2 operator GRC)"
echo "UI: Settings → Sync CRA/NIS2 / CRA readiness / evidence"
