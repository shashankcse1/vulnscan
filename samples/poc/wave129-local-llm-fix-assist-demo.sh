#!/usr/bin/env bash
# Wave 129 — Local-LLM fix assist (Ollama) lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 129 Local-LLM fix assist → ${BASE} =="

echo "-- Status (Ollama probe + air-gap cue)"
curl -sS "${BASE}/api/v1/remediation/llm/status" "${HDR[@]}" \
  | jq '{feature,ollamaReachable,model,airGap,provider,cue}' 2>/dev/null || true

echo "-- Suggest (forceSeed — lab-safe)"
curl -sS -X POST "${BASE}/api/v1/remediation/llm/suggest" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"title":"lodash prototype pollution","package":"lodash","cve":"CVE-2024-9999","remediation":"Upgrade lodash to 4.17.21","forceSeed":true,"dryRun":false}' \
  | jq '{provider,runId,responseChars,suggestion:(.suggestion//"")|.[0:120]}' 2>/dev/null || true

echo "-- Batch suggest (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/remediation/llm/suggest/batch" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{count,limit,items:(.items//[])|map({findingId,provider,runId})|.[0:3]}' 2>/dev/null || true

echo "-- Apply (dry-run)"
curl -sS -X POST "${BASE}/api/v1/remediation/llm/apply" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"suggestion":"Upgrade lodash to 4.17.21"}' \
  | jq '{dryRun,applied,patchPlan,fixPrHint}' 2>/dev/null || true

echo "-- Summary + recent runs"
curl -sS "${BASE}/api/v1/remediation/llm/summary" "${HDR[@]}" \
  | jq '{runs,cacheEntries,accepted,byProvider,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/remediation/llm/runs?limit=3" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({provider,mode,responseChars})}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/remediation/llm/cache/lookup?cve=CVE-2024-9999&package=lodash" "${HDR[@]}" \
  | jq '{fingerprint,hit,provider}' 2>/dev/null || true

echo "OK — Wave 129 local-LLM fix assist lite (not Copilot Autofix SaaS / not Snyk DeepCode AI cloud)"
echo "UI: Settings → LLM fix assist (local) / LLM suggest seed"
echo "Live Ollama: export OLLAMA_URL=http://127.0.0.1:11434 OLLAMA_MODEL=llama3.2 (disable air-gap to use OLLAMA provider)"
