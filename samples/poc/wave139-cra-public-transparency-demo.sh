#!/usr/bin/env bash
# Wave 139 — CRA Art.13/14 public transparency endpoints lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 139 CRA public transparency → ${BASE} =="

echo "-- Admin sync (forceSeed config + products)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/transparency/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{productsUpserted:(.transparency.productsUpserted//.productsUpserted),org:(.transparency.config.orgName//.config.orgName),cue:(.transparency.cue//.cue)}' 2>/dev/null || true

echo "-- Public products (no API key required when GET /api/v1/public/cra is permitted)"
curl -sS "${BASE}/api/v1/public/cra/products" \
  | jq '{count:(.transparency.count//.count),first:(.transparency.items//.items//[])[0]|{remoteId,name,status,supportPeriodEnd}}' 2>/dev/null || true

REMOTE_ID=$(curl -sS "${BASE}/api/v1/public/cra/products" \
  | jq -r '(.transparency.items//.items//[])[0].remoteId // empty' 2>/dev/null || true)

if [[ -n "${REMOTE_ID:-}" ]]; then
  echo "-- Product detail ${REMOTE_ID}"
  curl -sS "${BASE}/api/v1/public/cra/products/${REMOTE_ID}" \
    | jq '{remoteId:(.transparency.remoteId//.remoteId),supportPeriodEnd:(.transparency.supportPeriodEnd//.supportPeriodEnd)}' 2>/dev/null || true
fi

echo "-- Support periods table"
curl -sS "${BASE}/api/v1/public/cra/support-periods" \
  | jq '{org:(.transparency.orgName//.orgName),count:(.transparency.count//.count),soon:([(.transparency.items//.items//[])[]|select(.soonExpiring==true)]|length)}' 2>/dev/null || true

echo "-- Disclosure policy"
curl -sS "${BASE}/api/v1/public/cra/disclosure-policy" \
  | jq '{ack:(.transparency.acknowledgeHours//.acknowledgeHours),fix:(.transparency.criticalFixHours//.criticalFixHours),email:(.transparency.contactEmail//.contactEmail)}' 2>/dev/null || true

echo "-- security.txt (text/plain)"
curl -sS "${BASE}/api/v1/public/cra/security.txt" | head -n 8 || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/public/cra/summary" \
  | jq '{active:(.transparency.activeProducts//.activeProducts),soonExpiring:(.transparency.soonExpiringSupport//.soonExpiringSupport),wave:(.transparency.wave//.wave)}' 2>/dev/null || true

echo "OK — Wave 139 CRA public transparency lite (not notified-body portal / not ENISA registry SaaS / not full CMS)"
echo "UI: Settings → Sync CRA transparency / Show disclosure policy"
