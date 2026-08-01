# VulnScan polyglot IAST agents (Wave 35)

Real runtime agents that post to the shared `POST /api/v1/iast/events` contract.
Honest scope: **sink heuristics** (SQLi / command injection / SSRF / cleartext HTTP), not Contrast-class taint tracking.

| Agent | Path | Activate |
|-------|------|----------|
| Java | `vulnscan-iast-agent` (Maven module) | `-javaagent:…jar` |
| Node | `agents/node/vulnscan-iast.js` | `NODE_OPTIONS='--require ./agents/node/vulnscan-iast.js'` |
| Python | `agents/python/vulnscan_iast` | `PYTHONPATH=agents/python` + `import vulnscan_iast` |
| .NET | `agents/dotnet/VulnScan.Iast` | `app.UseVulnScanIast()` or `VulnScanIastAgent.Install()` |

## Common env

| Variable | Default |
|----------|---------|
| `VULNSCAN_URL` | `http://localhost:8080` |
| `VULNSCAN_API_KEY` | (empty) |
| `VULNSCAN_IAST_AGENT_ID` | `<lang>-<pid>` |
| `VULNSCAN_IAST_APP` | `<lang>-app` |
| `VULNSCAN_IAST_RASP_BLOCK` | `false` |

## Registry

Successful ingest updates `GET /api/v1/iast/agents` and `/iast/agents/summary`.
