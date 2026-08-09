#!/usr/bin/env bash
# Waves 343–349 — ASPM parity Phase 0 (auto-resolve, risk expiry, branch scope, VEX author, BOM delta, parser SPI)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 343–349 ASPM parity Phase 0 @ ${BASE} =="

echo "-- 344 accepted-risk expiry dry-run --"
curl -sS -X POST "${BASE}/api/v1/suppressions/expire-and-reopen" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"reopenFindings":true}' \
  | jq '.acceptedRiskExpiry|{wave,dryRun,wouldExpire,wouldReopen}' 2>/dev/null || true

echo "-- 345 findings by branch scope --"
curl -sS -X POST "${BASE}/api/v1/findings/by-scope" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"branch":"main","limit":10}' \
  | jq '{wave,matchedScans,count}' 2>/dev/null || true

echo "-- 347 SBOM delta recent --"
curl -sS "${BASE}/api/v1/sboms/delta-alert/recent?limit=5" "${HDR[@]}" \
  | jq '{wave,count}' 2>/dev/null || true

echo "-- 348 import parser SPI --"
curl -sS "${BASE}/api/v1/imports/parsers" "${HDR[@]}" \
  | jq '{wave,count,formats:[.parsers[]?.formatId]}' 2>/dev/null || true

echo "-- 343 auto-resolve (expects currentScanId; dry-run cue) --"
curl -sS -X POST "${BASE}/api/v1/findings/auto-resolve" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"dryRun\":true,\"currentScanId\":\"${CURRENT_SCAN_ID:-00000000-0000-0000-0000-000000000001}\"}" \
  | jq '.autoResolve//{error:.}' 2>/dev/null || true

echo "-- 349 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "FINDING_AUTO_RESOLVE_LITE" or . == "ACCEPTED_RISK_EXPIRY_LITE" or . == "BRANCH_SCOPED_FINDINGS_LITE" or . == "OPENVEX_AUTHOR_LITE" or . == "SBOM_DELTA_ALERT_LITE" or . == "IMPORT_PARSER_SPI_LITE"))' 2>/dev/null || true

echo "== Wave 343–349 demo done =="
