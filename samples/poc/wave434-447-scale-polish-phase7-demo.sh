#!/usr/bin/env bash
# Waves 434–447 — Scale & polish Phase 7
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 434–447 Scale & polish Phase 7 @ ${BASE} =="

echo "-- 434 scale suite --"
curl -sS -X POST "${BASE}/api/v1/scale/findings/suite/plan" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"labCap":10000}' \
  | jq '.findingsScaleSuite|{wave,effectiveCount,phaseCount}' 2>/dev/null || true

echo "-- 435 keyset --"
curl -sS -X POST "${BASE}/api/v1/findings/keyset" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"limit":20}' \
  | jq '.findingKeyset|{wave,count}' 2>/dev/null || true

echo "-- 436 backup plan --"
curl -sS -X POST "${BASE}/api/v1/tenants/backup/plan" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.tenantBackup|{wave,stepCount}' 2>/dev/null || true

echo "-- 437 restore plan --"
curl -sS -X POST "${BASE}/api/v1/tenants/restore/plan" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.tenantRestore|{wave,stepCount}' 2>/dev/null || true

echo "-- 438 multi-region health --"
curl -sS -X POST "${BASE}/api/v1/ops/multi-region/health/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.multiRegionHealth|{wave,regionCount,passed}' 2>/dev/null || true

echo "-- 439 excel export --"
curl -sS -X POST "${BASE}/api/v1/findings/export.xlsx" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"limit":10}' \
  | jq '.findingsExcelExport|{wave,rowCount}' 2>/dev/null || true

echo "-- 440 codecharta --"
curl -sS -X POST "${BASE}/api/v1/exports/codecharta" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"limit":10}' \
  | jq '.codeChartaExport|{wave,nodeCount}' 2>/dev/null || true

echo "-- 441 digest preview --"
curl -sS -X POST "${BASE}/api/v1/digests/channels/preview" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"channel":"slack"}' \
  | jq '.digestChannel|{wave,channel}' 2>/dev/null || true

echo "-- 442 finding notes --"
curl -sS "${BASE}/api/v1/findings/seed/notes" "${HDR[@]}" \
  | jq '{wave,count}' 2>/dev/null || true

echo "-- 443 faraday deepen --"
curl -sS -X POST "${BASE}/api/v1/integrations/faraday/workspaces/import-deepen" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.faradayImportDeepen|{wave,workspaceCount}' 2>/dev/null || true

echo "-- 444 list SLO --"
curl -sS -X POST "${BASE}/api/v1/scale/findings/list-slo/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"p95BudgetMs":5000}' \
  | jq '.findingListSlo|{wave,passed,elapsedMs}' 2>/dev/null || true

echo "-- 445 board + 446 gate --"
curl -sS -X POST "${BASE}/api/v1/ops/scale-polish/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.scalePolishBoard|{wave,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["SCALE","BACKUP","HEALTH","EXPORT"],"maxGaps":999,"dryRun":true,"maxScalePolishFails":999,"minScalePolishSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[].code] | map(select(startswith("FINDINGS_SCALE") or startswith("FINDING_KEYSET") or startswith("TENANT_") or startswith("MULTI_REGION") or startswith("FINDINGS_EXCEL") or startswith("CODECHARTA") or startswith("SLACK_TEAMS") or startswith("FINDING_NOTES") or startswith("FARADAY_IMPORT") or startswith("FINDING_LIST_SLO") or startswith("SCALE_POLISH") or startswith("EU_GATE_SCALE")))' 2>/dev/null || true

echo "== done =="
