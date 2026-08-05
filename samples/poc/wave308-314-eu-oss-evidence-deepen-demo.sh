#!/usr/bin/env bash
# Waves 308–314 — EU OSS evidence deepen (Prowler→Art.21, SARIF counsel, Trivy/Grype eval, portal/digest)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 308–314 EU OSS evidence deepen @ ${BASE} =="

echo "-- 308 Prowler → NIS2 Art.21 --"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/art21/evidence/from-prowler" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.nis2Art21Evidence|{wave,mappedMeasures,failedChecks}' 2>/dev/null || true

echo "-- 309 SARIF excerpt → counsel --"
curl -sS -X POST "${BASE}/api/v1/aspm/sarif-merge/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true}' >/dev/null
curl -sS -X POST "${BASE}/api/v1/aspm/sarif-merge/tag-articles" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false}' >/dev/null
curl -sS "${BASE}/api/v1/aspm/sarif-merge/excerpt" "${HDR[@]}" \
  | jq '.sarifMerge|{wave,taggedCount,byArticle}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/compliance/eu/counsel-pack/gap-brief" "${HDR[@]}" \
  | jq '.euCounselPack|{wave,gapCount,sarifTagged:(.sarifMergeGaps.taggedCount)}' 2>/dev/null || true

echo "-- 310 GitLab sample + gate SARIF EU tags (sample path) --"
ls samples/ci/gitlab-ci/vulnscan-eu-evidence-gate.yml 2>/dev/null || true

echo "-- 311 Trivy + Grype evaluate --"
curl -sS -X POST "${BASE}/api/v1/integrations/trivy/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '{wave,evaluated,failed,mode}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/grype/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '{wave,evaluated,failed,mode}' 2>/dev/null || true

echo "-- 312 public portal SBOM freshness cue --"
curl -sS "${BASE}/api/v1/public/cra/portal" \
  | jq '.publicPortal|{sbomFreshness,sbomAgeHours,sbomRecommendRescan}' 2>/dev/null || true

echo "-- 313 week-ops digest embeds --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/weekly-digest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '{wave,sarifMergeSummary,euEvidenceGateSummary}' 2>/dev/null || true

echo "-- 314 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "PROWLER_NIS2_ART21_LITE" or . == "TRIVY_GRYPE_EVAL_LITE" or . == "WEEK_OPS_SARIF_EVIDENCE_DIGEST_LITE" or . == "CRA_PORTAL_SBOM_FRESHNESS_CUE_LITE"))' 2>/dev/null || true

echo "== Wave 308–314 demo done =="
