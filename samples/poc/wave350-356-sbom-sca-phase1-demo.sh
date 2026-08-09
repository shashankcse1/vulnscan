#!/usr/bin/env bash
# Waves 350–356 — SBOM/SCA Phase 1 (BOM inventory, VDR, CSAF VEX, hash integrity, policy CEL, blast + SBOM/VEX gate)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 350–356 SBOM/SCA Phase 1 @ ${BASE} =="

echo "-- 350 BOM inventory --"
curl -sS -X POST "${BASE}/api/v1/sboms/inventory" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"limit":20}' \
  | jq '.bomInventory|{wave,sbomCount,uniqueComponents,continuousArmed}' 2>/dev/null || true

echo "-- 351 VDR export dry-run --"
curl -sS -X POST "${BASE}/api/v1/compliance/vdr/export" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"limit":10}' \
  | jq '.vdrExport|{wave,dryRun,vulnerabilityCount}' 2>/dev/null || true

echo "-- 352 CSAF VEX export --"
curl -sS -X POST "${BASE}/api/v1/vex/csaf/export" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.csafVexExport|{wave,dryRun}' 2>/dev/null || true

echo "-- 353 SBOM hash integrity --"
curl -sS -X POST "${BASE}/api/v1/sboms/hash-integrity/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"minCoveragePercent":0}' \
  | jq '.sbomHashIntegrity|{wave,coveragePercent,passed,components}' 2>/dev/null || true

echo "-- 355 evidence-gate failOn SBOM+VEX --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["SBOM","VEX"],"maxGaps":999,"dryRun":true,"maxStaleSboms":999,"minVexStatements":0}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- 356 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "BOM_INVENTORY_SPDX_LITE" or . == "VDR_EXPORT_LITE" or . == "CSAF_VEX_IO_LITE" or . == "SBOM_HASH_INTEGRITY_LITE" or . == "COMPONENT_POLICY_CEL_LITE" or . == "FINDING_BLAST_SBOM_VEX_GATE_LITE"))' 2>/dev/null || true

echo "== Wave 350–356 demo done =="
