#!/usr/bin/env bash
# Waves 357–363 — SBOM/SCA Phase 1b (license groups, SPDX↔CDX, freshness SLO, multi-feed, explorer, LICENSE gate)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 357–363 SBOM/SCA Phase 1b @ ${BASE} =="

echo "-- 357 license groups --"
curl -sS "${BASE}/api/v1/licenses/groups" "${HDR[@]}" \
  | jq '.licenseGroups|{wave,count}' 2>/dev/null || true

echo "-- 358 SPDX↔CDX convert --"
curl -sS -X POST "${BASE}/api/v1/sboms/convert" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"direction":"cdx-to-spdx","content":"{\"bomFormat\":\"CycloneDX\",\"components\":[{\"name\":\"demo\",\"version\":\"1.0\"}]}"}' \
  | jq '.sbomConvert|{wave,sourceFormat,targetFormat,componentCount}' 2>/dev/null || true

echo "-- 359 freshness SLO --"
curl -sS -X POST "${BASE}/api/v1/sboms/freshness-slo/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"minFreshnessPercent":0,"maxStale":999}' \
  | jq '.sbomFreshnessSlo|{wave,freshnessPercent,passed,stale}' 2>/dev/null || true

echo "-- 360 multi-feed provenance --"
curl -sS -X POST "${BASE}/api/v1/findings/multi-feed-provenance" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"minEngines":2}' \
  | jq '.multiFeedProvenance|{wave,uniqueKeys,multiFeedCount}' 2>/dev/null || true

echo "-- 361 SBOM explore --"
curl -sS -X POST "${BASE}/api/v1/sboms/explore" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"limit":10}' \
  | jq '.sbomExplorer|{wave,count,scannedSboms}' 2>/dev/null || true

echo "-- 362 LICENSE evidence gate --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["LICENSE"],"maxGaps":999,"dryRun":true,"maxDeniedLicenses":999}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- 363 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "LICENSE_GROUPS_LITE" or . == "SPDX_CDX_CONVERT_LITE" or . == "SBOM_FRESHNESS_SLO_LITE" or . == "MULTI_FEED_PROVENANCE_LITE" or . == "SBOM_EXPLORER_LITE" or . == "EU_GATE_LICENSE_LITE"))' 2>/dev/null || true

echo "== Wave 357–363 demo done =="
