#!/usr/bin/env bash
# Waves 315–321 — EU OSS evidence deepen II (Checkov/Semgrep/kube-bench/Cosign + SARIF gate/DD/MSSP)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 315–321 EU OSS evidence deepen II @ ${BASE} =="

echo "-- 315 Checkov → Art.13 --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/design-tags/from-checkov" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.craDesignTags|{wave,count}' 2>/dev/null || true

echo "-- 316 Semgrep → Art.13 --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/design-tags/from-semgrep" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.craDesignTags|{wave,count}' 2>/dev/null || true

echo "-- 317 kube-bench → Art.21 --"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/art21/evidence/from-kube-bench" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.nis2Art21Evidence|{wave,mappedMeasures}' 2>/dev/null || true

echo "-- 318 evidence-gate SARIF dimension --"
curl -sS -X POST "${BASE}/api/v1/aspm/sarif-merge/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true}' >/dev/null
curl -sS -X POST "${BASE}/api/v1/aspm/sarif-merge/tag-articles" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false}' >/dev/null
curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["SARIF"],"maxUntagged":999,"minTagged":1,"maxGaps":0,"dryRun":true}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount}' 2>/dev/null || true

echo "-- 319 Cosign/Syft + SBOM attest --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/sbom-attest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true,"imageRef":"lab/app:1"}' \
  | jq '.sbomAttest|{wave,provenanceHash:(.provenanceHash[0:12]),sbomDigest:(.sbomDigest[0:12])}' 2>/dev/null || true

echo "-- 320 SARIF DefectDojo export --"
curl -sS "${BASE}/api/v1/aspm/sarif-merge/export?format=defectdojo" "${HDR[@]}" \
  | jq '.sarifMerge|{format,count,wave}' 2>/dev/null || true

echo "-- 321 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "CHECKOV_EVAL_ART13_LITE" or . == "KUBE_BENCH_ART21_LITE" or . == "EU_GATE_SARIF_TAGS_LITE" or . == "COSIGN_SYFT_ATTEST_LITE" or . == "SARIF_DD_MSSP_COUNSEL_LITE"))' 2>/dev/null || true

echo "== Wave 315–321 demo done =="
