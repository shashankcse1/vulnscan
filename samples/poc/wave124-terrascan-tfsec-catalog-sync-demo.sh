#!/usr/bin/env bash
# Wave 124 — Terrascan / tfsec IaC policy catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 124 Terrascan/tfsec IaC policy catalog sync → ${BASE} =="

echo "-- Sync packs + policies (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/terrascan/packs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/terrascan/policies/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Packs"
curl -sS "${BASE}/api/v1/integrations/terrascan/packs?q=terrascan" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,packType,packVersion,ruleCount})}' 2>/dev/null || true

PACK_ID=$(curl -sS "${BASE}/api/v1/integrations/terrascan/packs?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${PACK_ID:-}" ]]; then
  echo "-- Bind first pack"
  curl -sS -X POST "${BASE}/api/v1/integrations/terrascan/packs/${PACK_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Policies + pull-mapped into terrascan_policy_cache"
curl -sS "${BASE}/api/v1/integrations/terrascan/policies?severity=HIGH&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({policyId,category,severity,title})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/terrascan/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/terrascan/cache/lookup?policyId=AWS.S3.DS.High.1043" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({policyId,category,severity,title})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/terrascan/packs/summary" "${HDR[@]}" \
  | jq '{packs,policies,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 124 Terrascan/tfsec IaC policy catalog lite (not Accurics/Tenable Terrascan SaaS / Aqua tfsec Cloud)"
echo "UI: Settings → Sync Terrascan / Terrascan pull-mapped"
echo "Also: Checkov CKV_AWS_* findings enrich from terrascan_policy_cache when pulled"
