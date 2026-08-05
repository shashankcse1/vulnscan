#!/usr/bin/env bash
# Wave 101 — Checkov / Bridgecrew policy pack catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 101 Checkov / Bridgecrew sync → ${BASE} =="

echo "-- Sync packs (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/checkov/packs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Sync policies (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/checkov/policies/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- List packs"
curl -sS "${BASE}/api/v1/integrations/checkov/packs?q=terraform" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,remoteId,frameworks,engine})}' 2>/dev/null || true

PACK_ID=$(curl -sS "${BASE}/api/v1/integrations/checkov/packs?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${PACK_ID:-}" ]]; then
  echo "-- Bind first pack (autoCreate app)"
  curl -sS -X POST "${BASE}/api/v1/integrations/checkov/packs/${PACK_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Pull-mapped into local IaC rulesets"
curl -sS -X POST "${BASE}/api/v1/integrations/checkov/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":5,"bindApps":true}' \
  | jq '{pulled,bound,items:(.items//[])|map({name,localRulesetId,applicationId})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/checkov/packs/summary" "${HDR[@]}" \
  | jq '{packs,policies,bound,pulled,localBridgecrewSource,cue}' 2>/dev/null || true

echo "OK — Wave 101 Checkov / Bridgecrew sync lite (not full Bridgecrew / Prisma Cloud policy SaaS)"
echo "UI: Settings → Sync Checkov Cloud / Checkov Cloud pull-mapped"
