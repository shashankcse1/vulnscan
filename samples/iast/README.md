# IAST / RASP event contract

VulnScan accepts runtime IAST events over a **language-agnostic HTTP contract**.
**Wave 35** ships real agents for Java, Node, Python, and .NET (sink heuristics — not full taint).

## Agents

| Language | Location | How to run |
|----------|----------|------------|
| Java | `vulnscan-iast-agent` | `-javaagent:vulnscan-iast-agent.jar` |
| Node | `agents/node/vulnscan-iast.js` | `NODE_OPTIONS='--require ./agents/node/vulnscan-iast.js' node app.js` |
| Python | `agents/python/vulnscan_iast` | `PYTHONPATH=agents/python python -c "import vulnscan_iast"` |
| .NET | `agents/dotnet/VulnScan.Iast` | `app.UseVulnScanIast()` |

See `agents/README.md` for env vars (`VULNSCAN_URL`, `VULNSCAN_API_KEY`, …).

## Endpoint

```http
POST /api/v1/iast/events
Content-Type: application/json
X-API-Key: <optional>

[
  {
    "agentId": "my-agent-1",
    "appName": "checkout",
    "language": "node",
    "agentVersion": "0.1.0",
    "eventType": "SQL_INJECTION",
    "severity": "CRITICAL",
    "title": "Tainted SQL",
    "location": "routes/users.js:42",
    "evidence": "SELECT …"
  }
]
```

Also accepts a wrapper: `{ "events": [ … ] }` when scanning a file via `IAST` target type.

`GET /api/v1/iast/events` lists recent events (ANALYST+).  
`GET /api/v1/iast/agents` / `/iast/agents/summary` — Wave 35 agent registry (last-seen / by language).

## Fields

| Field | Required | Notes |
|-------|----------|--------|
| `agentId` | recommended | Agent instance id |
| `appName` | recommended | Application / service name |
| `language` | optional | `java` \| `node` \| `python` \| `dotnet` \| `go` (aliases: `js`→`node`, `csharp`→`dotnet`, …) |
| `agentVersion` | optional | Wave 35 — agent semver for registry |
| `eventType` | yes (default `RUNTIME`) | e.g. `SQL_INJECTION`, `XSS`, `SSRF` |
| `severity` | recommended | `CRITICAL` \| `HIGH` \| `MEDIUM` \| `LOW` \| `INFO` |
| `title` | recommended | Short finding title |
| `location` | recommended | File:line / class.method |
| `evidence` | optional | Sink / payload snippet |

## Samples

| File | Language |
|------|----------|
| `events.json` | Java-shaped demo (no language tag; treated as untagged) |
| `events-node.json` | Node |
| `events-dotnet.json` | .NET |
| `events-python.json` | Python |

```bash
# from repo root, server on :8080
curl -sS -X POST http://localhost:8080/api/v1/iast/events \
  -H 'Content-Type: application/json' \
  -d "$(jq -c '.events' samples/iast/events-node.json)"
```

Or run `samples/poc/wave35-platform-depth-demo.sh` / `samples/poc/wave22-iast-demo.sh`.

## Honest scope

Sink-pattern heuristics (SQLi / command injection / SSRF / cleartext HTTP) with optional RASP block.
Not Contrast/Seeker-class taint tracking across frameworks.
