# VulnScan — 2-hour agent run plan

**Goal:** Keep shipping OSS/control-plane leadership packs (Dependabot / DefectDojo / Dependency-Track / Semgrep / Harbor CP) for **2 hours**, without chasing Wiz/Snyk/Falcon SaaS parity.

**Workspace:** `/Users/sk/Projects/vulnscan`  
**Verify with:** Java 17 (`JAVA_HOME=/opt/homebrew/opt/openjdk@17`), `mvn -pl vulnscan-server -am clean test -Dtest=<WaveApiTest>`  
**Do not:** commit unless asked; edit `.cursor/plans/`; ship Harbor blob daemon / Falcon Identity / full OIDC IdP / FOSSA license graph.

---

## Cadence

| Mode | Interval | Duration | Ticks |
|------|----------|----------|-------|
| Session loop (this chat) | every **20 minutes** | **2 hours** | **6** (+ immediate tick 0) |
| Sentinel | `AGENT_LOOP_TICK_vulnscan_2h` | stop after tick 6 or ~2h wall clock | |

Each tick: audit remaining gap → ship one coherent wave pack → demo script + DESIGN/README one-liner + focused ApiTest → stop if build red until fixed.

---

## Tick agenda (Wave 40+)

| Tick | ~time | Pack | Ship |
|------|-------|------|------|
| **0** | t=0 | **Wave 40 — OSS program depth** | Multi-ecosystem auto-PRs; SLA policy CRUD; exception renew/expire-sweep; portfolio health; DefectDojo export + finding retest |
| **1** | +20m | **Wave 41 — Watch & schedule ops** | CVE/package watchlists; schedules PUT + run-now + lastRun UX; stretch: suppressions UI `expiresOn` polish |
| **2** | +40m | **Wave 42 — Supply-chain attest lite** | Provenance/SLSA cue deepen (predicate parse lite); SBOM freshness gate on analysis policy; registry project CVE trend |
| **3** | +60m | **Wave 43 — ASPM triage depth** | Finding bulk reopen; risk explain endpoint; assignment rule templates; campaign SLA link |
| **4** | +80m | **Wave 44 — CI decorate leadership** | Bitbucket/Gitea decorate samples; OPA pack gallery; gate SARIF annotations |
| **5** | +100m | **Wave 45 — Export & sync** | DT BOM pull sync lite; Faraday export; OpenVEX push; findings CSV columns for license/EPSS |
| **6** | +120m | **Stop** | Summarize shipped waves; list remaining cut-list; no new tick |

If a tick finishes early, pull the next row forward. If blocked, ship a thinner lite (API + test + DESIGN) and continue.

---

## Hard skip (every tick)

- Harbor blob registry daemon  
- Falcon Identity Protection  
- Cloud snapshot create/attach as primary work  
- Full DefectDojo Product/Engagement SaaS  
- Full Dependabot grouped multi-repo product  
- Configurable RiskScorer weights (unless trivial)  
- Commercial ASM warehouse  

---

## Definition of done (per tick)

1. Flyway only when schema needed (`V{n}__wave{N}_*.sql`)  
2. Service + REST under `/api/v1` matching prior Oss* controllers  
3. UI client method + minimal Settings/Risk/Portfolio/Findings wiring when user-facing  
4. `samples/poc/wave{N}-*-demo.sh` + README/DESIGN blurb + cut-list strike  
5. `*ApiTest` green on Java 17  

---

## How this session is armed

Background shell sleeps **1200s**, emits `AGENT_LOOP_TICK_vulnscan_2h` with the next-wave prompt, repeats until 6 ticks or stopped.

To stop early: ask the agent to kill the loop PID.
