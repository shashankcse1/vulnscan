#!/usr/bin/env bash
# Waves 392–405 — Runtime Phase 4 (Wazuh/Falco CI/osquery/joins/kill-chain/eBPF/drift/STIX/heatmap/timeline/board/gate/playbooks)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 392–405 Runtime Phase 4 @ ${BASE} =="

echo "-- 392 Wazuh evaluate --"
curl -sS -X POST "${BASE}/api/v1/integrations/wazuh/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.wazuh|{wave,failed,passed}' 2>/dev/null || true

echo "-- 393 Falco CI gate --"
curl -sS -X POST "${BASE}/api/v1/integrations/falco/ci-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"maxCritical":999,"maxHigh":999}' \
  | jq '.falcoCiGate|{wave,passed,critical,high}' 2>/dev/null || true

echo "-- 394 osquery jobs --"
curl -sS -X POST "${BASE}/api/v1/integrations/osquery/jobs" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.osqueryJobs|{wave,enqueued}' 2>/dev/null || true

echo "-- 395 join scores --"
curl -sS -X POST "${BASE}/api/v1/cnapp/runtime/join-scores" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"limit":10}' \
  | jq '.runtimeJoinScores|{wave,count,highConfidence}' 2>/dev/null || true

echo "-- 396 kill-chain --"
curl -sS -X POST "${BASE}/api/v1/cnapp/runtime/kill-chain" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"limit":10}' \
  | jq '.runtimeKillChain|{wave,count}' 2>/dev/null || true

echo "-- 397 eBPF ingest --"
curl -sS -X POST "${BASE}/api/v1/runtime/ebpf/ingest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true,"engine":"TETRAGON"}' \
  | jq '.ebpfIngest|{wave,accepted,engine}' 2>/dev/null || true

echo "-- 398 container drift --"
curl -sS -X POST "${BASE}/api/v1/cnapp/runtime/container-drift" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.containerDrift|{wave,driftCount}' 2>/dev/null || true

echo "-- 399 suppressions --"
curl -sS -X POST "${BASE}/api/v1/cnapp/runtime/suppressions/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.runtimeSuppressions|{wave,synced}' 2>/dev/null || true

echo "-- 400 STIX export --"
curl -sS -X POST "${BASE}/api/v1/cnapp/runtime/stix/export" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"limit":10}' \
  | jq '.runtimeStix|{wave,objectCount}' 2>/dev/null || true

echo "-- 401 ATT&CK heatmap --"
curl -sS -X POST "${BASE}/api/v1/cnapp/runtime/attack-heatmap" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '.runtimeAttackHeatmap|{wave,tacticCount}' 2>/dev/null || true

echo "-- 402 incident timeline --"
curl -sS -X POST "${BASE}/api/v1/cnapp/runtime/incident-timeline" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"limit":20}' \
  | jq '.runtimeIncidentTimeline|{wave,eventCount}' 2>/dev/null || true

echo "-- 403 runtime board --"
curl -sS -X POST "${BASE}/api/v1/cnapp/runtime/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.runtimeBoard|{wave,sensorCount,totalFailed}' 2>/dev/null || true

echo "-- 404 evidence-gate RUNTIME|CDR|FALCO --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["RUNTIME","CDR","FALCO"],"maxGaps":999,"dryRun":true,"maxRuntimeFails":999,"minRuntimeSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- 405 playbooks --"
curl -sS -X POST "${BASE}/api/v1/cnapp/runtime/playbooks/reload" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false}' \
  | jq '.runtimePlaybooks|{wave,reloaded}' 2>/dev/null || true

echo "-- honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "WAZUH_EVAL_ART21_LITE" or . == "RUNTIME_EVIDENCE_BOARD_LITE" or . == "EU_GATE_RUNTIME_CDR_LITE" or . == "RUNTIME_PLAYBOOK_TEMPLATES_LITE"))' 2>/dev/null || true

echo "== Wave 392–405 demo done =="
