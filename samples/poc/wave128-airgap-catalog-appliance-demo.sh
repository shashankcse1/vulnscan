#!/usr/bin/env bash
# Wave 128 — Air-gap catalog appliance + blind-spot coverage pack lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 128 Air-gap catalog appliance → ${BASE} =="

echo "-- Manifest (local catalog domains)"
curl -sS "${BASE}/api/v1/integrations/airgap/manifest" "${HDR[@]}" \
  | jq '{appliance,domainCount,domains:(.domains//[])|map({domain,status,itemCount})|.[0:6]}' 2>/dev/null || true

echo "-- Bundle plan (dry-run)"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/bundle/plan" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"forceSeed":true,"domains":["kubescape","gitleaks","trivy-db"]}' \
  | jq '{appliance,dryRun,count,planned:(.planned//[])|map({domain,wouldSync,status})}' 2>/dev/null || true

echo "-- Bundle sync (forceSeed — kubescape + gitleaks)"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/bundle/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"domains":["kubescape","gitleaks"]}' \
  | jq '{appliance,succeeded,failed,runId,results:(.results//[])|map({domain,ok,status})}' 2>/dev/null || true

echo "-- Export manifest (USB/sneakernet JSON)"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/bundle/export" "${HDR[@]}" \
  | jq '{appliance,exportedAt,ready,missing,stale,lastBundleAt}' 2>/dev/null || true

echo "-- Air-gap summary"
curl -sS "${BASE}/api/v1/integrations/airgap/summary" "${HDR[@]}" \
  | jq '{appliance,ready,stale,missing,seeded,lastBundleAt,cue}' 2>/dev/null || true

echo "-- Blind-spot summary + drivers"
curl -sS "${BASE}/api/v1/cnapp/blind-spot/summary" "${HDR[@]}" \
  | jq '{blindSpotScore,scoreScale,grade,unscannedRepos,missingAgents,unboundCatalogs,publicWithoutEdr,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/cnapp/blind-spot/drivers" "${HDR[@]}" \
  | jq '{blindSpotScore,count,items:(.items//[])|map({id,title,count,weight})|.[0:5]}' 2>/dev/null || true

echo "OK — Wave 128 air-gap catalog appliance lite (not physical appliance / not commercial air-gap sync SaaS)"
echo "UI: Settings → Air-gap bundle sync / Blind-spot summary"
