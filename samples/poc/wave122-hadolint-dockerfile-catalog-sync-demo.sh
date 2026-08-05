#!/usr/bin/env bash
# Wave 122 — Hadolint Dockerfile rule catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 122 Hadolint Dockerfile rule catalog sync → ${BASE} =="

echo "-- Sync configs + rules (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/hadolint/configs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/hadolint/rules/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Configs"
curl -sS "${BASE}/api/v1/integrations/hadolint/configs?q=hadolint" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,configType,configVersion,ruleCount})}' 2>/dev/null || true

CONFIG_ID=$(curl -sS "${BASE}/api/v1/integrations/hadolint/configs?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${CONFIG_ID:-}" ]]; then
  echo "-- Bind first config"
  curl -sS -X POST "${BASE}/api/v1/integrations/hadolint/configs/${CONFIG_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Rules + pull-mapped into hadolint_rule_cache"
curl -sS "${BASE}/api/v1/integrations/hadolint/rules?severity=HIGH&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({ruleId,tags,severity,title})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/hadolint/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/hadolint/cache/lookup?ruleId=DL3000" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({ruleId,severity,title})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/hadolint/configs/summary" "${HDR[@]}" \
  | jq '{configs,rules,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 122 Hadolint Dockerfile rule catalog lite (not Hadolint Cloud / commercial Dockerfile SaaS)"
echo "UI: Settings → Sync Hadolint / Hadolint pull-mapped"
echo "Also: Checkov CKV_DOCKER findings enrich from hadolint_rule_cache when pulled"
