#!/usr/bin/env bash
# Waves 322–328 — EU OSS evidence deepen III (Trivy/Grype Art.20, Gatekeeper/Kyverno Art.21, Hadolint/Dockle Art.13)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 322–328 EU OSS evidence deepen III @ ${BASE} =="

echo "-- 322 Trivy → Art.20 --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/art20/evidence/from-trivy" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.craArt20Evidence|{wave,mappedObligations,failedAdvisories}' 2>/dev/null || true

echo "-- 323 Grype → Art.20 --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/art20/evidence/from-grype" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.craArt20Evidence|{wave,mappedObligations}' 2>/dev/null || true

echo "-- 324 Gatekeeper → Art.21 --"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/art21/evidence/from-gatekeeper" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.nis2Art21Evidence|{wave,mappedMeasures}' 2>/dev/null || true

echo "-- 325 Kyverno → Art.21 --"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/art21/evidence/from-kyverno" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.nis2Art21Evidence|{wave,mappedMeasures}' 2>/dev/null || true

echo "-- 326 Hadolint → Art.13 --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/design-tags/from-hadolint" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.craDesignTags|{wave,count}' 2>/dev/null || true

echo "-- 327 Dockle → Art.13 --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/design-tags/from-dockle" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.craDesignTags|{wave,count}' 2>/dev/null || true

echo "-- 328 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "TRIVY_ART20_LITE" or . == "GRYPE_ART20_LITE" or . == "GATEKEEPER_ART21_LITE" or . == "KYVERNO_EVAL_ART21_LITE" or . == "HADOLINT_EVAL_ART13_LITE" or . == "DOCKLE_EVAL_ART13_LITE"))' 2>/dev/null || true

echo "== Wave 322–328 demo done =="
