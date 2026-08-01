#!/usr/bin/env bash
# Pull board-facing fields from GET /api/v1/metrics/overview
set -euo pipefail

URL="${VULNSCAN_URL:-http://localhost:8080}"
KEY="${VULNSCAN_API_KEY:-change-me}"

json="$(curl -sS "$URL/api/v1/metrics/overview" -H "X-API-Key: $KEY")"

if ! command -v jq >/dev/null 2>&1; then
  echo "$json"
  exit 0
fi

echo "=== VulnScan board metrics ==="
echo "URL: $URL"
echo
jq -r '
  "totalScans:          \(.totalScans // 0)",
  "repoCoveragePct:     \(.repoCoveragePct // 0)%",
  "reposScanned:        \(.reposScanned // 0)",
  "slaOverdue:          \(.slaOverdue // 0)",
  "unassignedCritical:  \(.unassignedCritical // 0)",
  "barePublicCompute:   \(.barePublicCompute // 0)",
  "publicCloudAssets:   \(.publicCloudAssets // 0)",
  "edrAgents:           \(.edrAgents // 0)",
  "edrHealthPct:        \(.edrHealthPct // 0)%",
  "mttrDays:            \(.mttrDays // 0)",
  "activeWaivers:       \(.activeWaivers // 0)",
  "expiringWaivers14d:  \(.expiringWaivers14d // 0)"
' <<<"$json"
