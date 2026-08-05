#!/usr/bin/env bash
# Waves 294–300 — EU OSS bridge capability pack (Kubescape/KICS/Gatekeeper evaluate,
# Falco NIS2 early-warning, CRA SBOM freshness gate, Cosign DoC bind)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Waves 294–300 EU OSS bridge → ${BASE} =="

echo "-- Wave 294: Kubescape evaluate lite + Art.21 evidence bridge"
curl -sS -X POST "${BASE}/api/v1/integrations/kubescape/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":true,"framework":"NSA"}' \
  | jq '{evaluated,failed,mode,wave,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/art21/evidence/from-kubescape" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false,"framework":"NSA"}' \
  | jq '{mappedMeasures:(.nis2Art21Evidence.mappedMeasures//.mappedMeasures),wave:(.nis2Art21Evidence.wave//.wave)}' 2>/dev/null || true

echo "-- Wave 295: KICS evaluate lite + CRA Art.13 design tags"
curl -sS -X POST "${BASE}/api/v1/integrations/kics/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":true}' \
  | jq '{failed,wave,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/compliance/cra/design-tags/from-kics" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":true}' \
  | jq '{count:(.craDesignTags.count//.count),firstTag:(.craDesignTags.taggedFindings[0].designTags[0]//null)}' 2>/dev/null || true

echo "-- Wave 296: Gatekeeper evaluate lite"
curl -sS -X POST "${BASE}/api/v1/integrations/gatekeeper/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":true}' \
  | jq '{resourceCount,failed,wave,cue}' 2>/dev/null || true

echo "-- Wave 297: Falco → NIS2 Art.23 early-warning cue"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/incidents/from-falco" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"events":[{"rule":"shell-spawn","priority":"CRITICAL","output":"Critical shell","hostname":"lab-01"}]}' \
  | jq '{earlyWarningCount:(.nis2EarlyWarning.earlyWarningCount//.earlyWarningCount),entityType:(.nis2EarlyWarning.earlyWarnings[0].entityType//null)}' 2>/dev/null || true

echo "-- Wave 298: CRA public SBOM freshness gate"
curl -sS "${BASE}/api/v1/compliance/cra/public-sboms/freshness-gate/summary" "${HDR[@]}" \
  | jq '{publishedSboms:(.sbomFreshnessGate.publishedSboms//.publishedSboms),wave:(.sbomFreshnessGate.wave//.wave)}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/compliance/cra/public-sboms/freshness-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true}' \
  | jq '{freshness:(.sbomFreshnessGate.freshness//.freshness),ageHours:(.sbomFreshnessGate.ageHours//.ageHours),recommendRescan:(.sbomFreshnessGate.recommendRescan//.recommendRescan)}' 2>/dev/null || true

echo "-- Wave 299: Cosign DoC bind"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/doc/cosign-bind" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"imageRef":"ghcr.io/vulnscan/demo:1.0.0","dryRun":true,"verify":true}' \
  | jq '{provenanceHash:(.cosignDocBind.provenanceHash//.provenanceHash),cosignVerified:(.cosignDocBind.cosignVerified//.cosignVerified),wave:(.cosignDocBind.wave//.wave)}' 2>/dev/null || true

echo "-- Wave 300: HonestGaps sample codes"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "KUBESCAPE_EVAL_LITE" or . == "KICS_EVAL_LITE" or . == "COSIGN_DOC_BIND_LITE"))' 2>/dev/null || true

echo "OK — Waves 294–300 EU OSS bridge (not Wiz/Falcon SaaS / not live KSPM / not Rekor / not ENISA filing)"
