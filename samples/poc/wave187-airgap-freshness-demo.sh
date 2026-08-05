#!/usr/bin/env bash
# Wave 187 — Air-gap catalog freshness SLA (FRESH / STALE / MISSING)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 187 air-gap freshness → ${BASE} =="

echo "-- Freshness before seeding"
curl -sS "${BASE}/api/v1/integrations/airgap/freshness" "${HDR[@]}" \
  | jq '{freshCount,openStaleCount,missingCount,wave}' 2>/dev/null || true

echo "-- Seed catalog domains (stamps last_verified_at)"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/bundle/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false,"domains":["kubescape","gitleaks"]}' \
  | jq '{succeeded,failed}' 2>/dev/null || true

echo "-- Freshness after seeding"
curl -sS "${BASE}/api/v1/integrations/airgap/freshness" "${HDR[@]}" \
  | jq '{freshCount,openStaleCount,missingCount,oldestVerifiedAt}' 2>/dev/null || true

echo "-- Per-domain SLA rows"
curl -sS "${BASE}/api/v1/integrations/airgap/freshness" "${HDR[@]}" \
  | jq '[.domains[] | select(.lastVerifiedAt != null)
         | {domain,freshnessStatus,ageHours,maxAgeDays}]' 2>/dev/null || true

echo "OK — Wave 187 freshness SLA (clock-based staleness, not a timestamp authority)"
