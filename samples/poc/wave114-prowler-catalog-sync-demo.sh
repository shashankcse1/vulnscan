#!/usr/bin/env bash
# Wave 114 — Prowler CSPM provider / check catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 114 Prowler catalog sync → ${BASE} =="

echo "-- Sync providers + checks (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/prowler/providers/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/prowler/checks/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Providers"
curl -sS "${BASE}/api/v1/integrations/prowler/providers?q=prowler" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,providerType,providerVersion,checkCount})}' 2>/dev/null || true

PROV_ID=$(curl -sS "${BASE}/api/v1/integrations/prowler/providers?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${PROV_ID:-}" ]]; then
  echo "-- Bind first provider"
  curl -sS -X POST "${BASE}/api/v1/integrations/prowler/providers/${PROV_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Checks + pull-mapped into prowler_check_cache"
curl -sS "${BASE}/api/v1/integrations/prowler/checks?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({checkId,service,tags,severity,version})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/prowler/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/prowler/cache/lookup?checkId=iam_user_mfa_enabled" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({checkId,service,severity,providerVersion})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/prowler/providers/summary" "${HDR[@]}" \
  | jq '{providers,checks,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 114 Prowler CSPM catalog lite (not Prowler Cloud / Prisma CSPM SaaS)"
echo "UI: Settings → Sync Prowler / Prowler pull-mapped"
