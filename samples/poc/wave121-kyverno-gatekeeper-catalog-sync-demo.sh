#!/usr/bin/env bash
# Wave 121 — Kyverno / Gatekeeper policy catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 121 Kyverno / Gatekeeper policy catalog sync → ${BASE} =="

echo "-- Sync packs + rules (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/kyverno/packs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/kyverno/rules/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Packs"
curl -sS "${BASE}/api/v1/integrations/kyverno/packs?q=kyverno" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,packType,packVersion,ruleCount})}' 2>/dev/null || true

PACK_ID=$(curl -sS "${BASE}/api/v1/integrations/kyverno/packs?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${PACK_ID:-}" ]]; then
  echo "-- Bind first pack"
  curl -sS -X POST "${BASE}/api/v1/integrations/kyverno/packs/${PACK_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Rules + pull-mapped into kyverno_policy_cache"
curl -sS "${BASE}/api/v1/integrations/kyverno/rules?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({policyName,kind,tags,severity,title})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/kyverno/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/kyverno/cache/lookup?policyName=disallow-privilege-escalation" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({policyName,kind,severity,title})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/kyverno/packs/summary" "${HDR[@]}" \
  | jq '{packs,rules,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 121 Kyverno / Gatekeeper policy catalog lite (not Kyverno Enterprise / Gatekeeper SaaS)"
echo "UI: Settings → Sync Kyverno / Kyverno pull-mapped"
echo "Also: Advanced → K8s admission gaps includes suggestedPolicies / catalogHints from cache"
