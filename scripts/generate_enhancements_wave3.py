#!/usr/bin/env python3
"""Generate E2001–E3000 (wave-3) niche backlog and expand catalog to 3000."""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JSON_PATH = ROOT / "vulnscan-engine/src/main/resources/enhancements-1000.json"
MD3 = ROOT / "docs/ENHANCEMENTS_3000.md"
PROGRESS = ROOT / "docs/ENHANCEMENTS_PROGRESS.json"

DOMAINS = [
    ("EU_CRA", "EU CRA manufacturer evidence (wave-3)", "EU-moat"),
    ("EU_NIS2", "EU NIS2 entity & authority (wave-3)", "EU-moat"),
    ("EU_DORA", "EU DORA ICT risk & TLPT (wave-3)", "EU-moat"),
    ("SOVEREIGN", "Sovereign / air-gap / residency (wave-3)", "EU-moat"),
    ("ASPM", "ASPM finding lifecycle (wave-3)", "OSS-parity"),
    ("SBOM_SCA", "SBOM / SCA / VEX / license (wave-3)", "OSS-parity"),
    ("SUPPLY", "Supply-chain provenance & graph (wave-3)", "OSS-parity"),
    ("CSPM_KSPM", "Cloud / K8s posture non-Wiz (wave-3)", "OSS-parity"),
    ("RUNTIME", "Runtime correlation non-daemon (wave-3)", "OSS-parity"),
    ("CI_DX", "CI / developer experience (wave-3)", "OSS-parity"),
    ("POLICY", "Policy-as-code & gates (wave-3)", "OSS-parity"),
    ("PORTAL", "Manufacturer / public portal (wave-3)", "EU-moat"),
    ("COUNSEL", "Counsel / auditor / authority handoff (wave-3)", "EU-moat"),
    ("MSSP_LITE", "Multi-tenant ops no TDE (wave-3)", "OSS-parity"),
    ("OPS_PLATFORM", "Operator / control-plane ops (wave-3)", "OSS-parity"),
    ("INTEGRATIONS", "Ticketing / notify / forge (wave-3)", "OSS-parity"),
    ("DATA_EXPORT", "Export / replay / custody (wave-3)", "OSS-parity"),
    ("UI_UX", "UI / workflow / accessibility (wave-3)", "OSS-parity"),
    ("PERF_SCALE", "Scale / SLO / reliability (wave-3)", "OSS-parity"),
    ("EVAL_BUYER", "Evaluator / procurement niche (wave-3)", "EU-moat"),
]

# Per-domain theme stems (10) × modifiers (5) = 50 unique titles
THEMES = {
    "EU_CRA": [
        "Art.13 residual-risk", "support-period", "DoC annex", "CVD embargo", "SKU readiness",
        "manufacturer RACI", "security-update publish", "conformity-route", "lab dual-control",
        "market-surveillance",
    ],
    "EU_NIS2": [
        "essential-entity scope", "Art.21 measure", "CSIRT notify", "significant-incident",
        "entity-group rollup", "authority handoff", "supplier criticality", "tabletop drill",
        "management attestation", "cross-border contact",
    ],
    "EU_DORA": [
        "ICT risk register", "TLPT scoping", "third-party register", "major-incident clock",
        "concentration risk", "resilience testing", "exit-plan", "ICT criticality",
        "register completeness", "fintech crosswalk",
    ],
    "SOVEREIGN": [
        "residency boundary", "air-gap sync", "region pin", "offline bundle", "egress deny",
        "sovereign backup", "data classification", "media custody", "allowlist drift",
        "failover tabletop",
    ],
    "ASPM": [
        "finding ownership", "duplicate cluster", "SLA pause", "suppression expiry",
        "severity override", "ticket sync", "fingerprint collision", "risk-accept",
        "backlog burn-down", "fix-verify",
    ],
    "SBOM_SCA": [
        "SBOM diff noise", "VEX freshness", "license conflict", "publish cadence",
        "reachability explain", "component alias", "EOL calendar", "SPDX validate",
        "quarantine parse", "roundtrip format",
    ],
    "SUPPLY": [
        "provenance edge", "supplier tier", "graph path noise", "attestation freshness",
        "third-party intake", "concentration heatmap", "exit-plan drill", "inheritance graph",
        "diligence questionnaire", "path deny-list",
    ],
    "CSPM_KSPM": [
        "posture drift", "namespace ownership", "benchmark gap", "admission dry-run",
        "RBAC overprivilege", "secret-age policy", "resource-quota", "privileged-pod",
        "multi-account rollup", "image provenance",
    ],
    "RUNTIME": [
        "ASPM correlation", "alert flood", "process lineage", "correlation confidence",
        "syscall noise", "acknowledge queue", "enrichment trust", "namespace playbook",
        "MTTD board", "offline import",
    ],
    "CI_DX": [
        "PR annotation noise", "cache warm", "fix-hint library", "gate explainability",
        "flaky gate", "policy waive", "monorepo rollup", "runner health",
        "developer SLA", "fix-verify evidence",
    ],
    "POLICY": [
        "policy pack pin", "failOn explain", "exception dual-control", "Rego noise",
        "alias collision", "waive analytics", "ENH range planner", "pack import conflict",
        "Kyverno conflict", "gate holiday SLA",
    ],
    "PORTAL": [
        "public badge stale", "language pack", "customer notice", "DoC QR freshness",
        "CVD public status", "SBOM publish link", "support badge sync", "visit sparkline",
        "offline cache", "SKU family rollup",
    ],
    "COUNSEL": [
        "binder version pin", "authority Q&A", "privilege log", "handoff ZIP",
        "work-product marker", "matter rollup", "redaction checklist", "liaison rota",
        "NIS2/DORA selector", "chain-of-custody",
    ],
    "MSSP_LITE": [
        "tenant template share", "isolation checklist", "quota budget", "onboard KPI",
        "no-TDE honest gap", "air-gap profile", "residency per tenant", "invite dual-control",
        "managed ops RACI", "template conflict",
    ],
    "OPS_PLATFORM": [
        "runbook freshness", "upgrade freeze", "connector health", "backup verify",
        "error budget", "secret rotate", "capacity planner", "rollback dry-run",
        "on-call rota", "config drift",
    ],
    "INTEGRATIONS": [
        "ticket field-map", "notify flood", "forge webhook", "custom-field catalog",
        "channel allowlist", "secret-redact", "PR annotation", "sync conflict",
        "delivery lag", "reopen queue",
    ],
    "DATA_EXPORT": [
        "custody hash-chain", "replay window", "export redaction", "restore integrity",
        "format roundtrip", "retention exception", "air-gap bundle", "volume sparkline",
        "snapshot drift", "archivists RACI",
    ],
    "UI_UX": [
        "keyboard path", "wizard abandon", "contrast CI", "screen-reader path",
        "focus-trap", "empty-state", "progress resume", "density preference",
        "theme template", "WCAG gap",
    ],
    "PERF_SCALE": [
        "error-budget burn", "lab capacity", "latency p99", "queue depth",
        "cache hit-rate", "DB pool", "batch window", "horizontal lab",
        "cost board lite", "burn-alert narrative",
    ],
    "EVAL_BUYER": [
        "RFP annex fill", "scorecard sparkline", "procurement FAQ", "ROI calculator",
        "reference-call", "export-control FAQ", "bug-bounty scope", "public-sector annex",
        "diligence pack", "cycle-time KPI",
    ],
}

MODS = [
    "wave-3 deepen cues",
    "completeness CI board",
    "dual-control queue lite",
    "auditor replay pack",
    "release-train freeze gate",
]


def pri_effort(i: int) -> tuple[str, str]:
    if i < 12:
        return "P0", "SML"[i % 3]
    if i < 35:
        return "P1", "SML"[i % 3]
    return "P2", "SML"[i % 3]


def generate_items(start_n: int = 2001):
    items = []
    n = start_n
    for domain, _section, niche in DOMAINS:
        themes = THEMES[domain]
        assert len(themes) == 10, domain
        idx = 0
        for theme in themes:
            for mod in MODS:
                pri, eff = pri_effort(idx)
                title = f"{theme} {mod}"
                items.append({
                    "id": f"E{n:04d}",
                    "n": n,
                    "priority": pri,
                    "effort": eff,
                    "niche": niche,
                    "title": title,
                    "domain": domain,
                    "shippedDedicated": False,
                    "status": "catalog",
                    "wave": 3,
                })
                n += 1
                idx += 1
    assert len(items) == 1000, len(items)
    assert n == 3001
    return items


def write_md(items):
    lines = [
        "# VulnScan — next 1000 niche enhancements (E2001–E3000)",
        "",
        "Append-only third wave of **implementable** enhancements deepening VulnScan's niche",
        "(self-hosted EU CRA/NIS2/DORA evidence control plane over OSS sensors).",
        "",
        "**Not in scope as product claims (hard skips):** ENISA live filing, eIDAS/HSM/Rekor product,",
        "Harbor blob daemon, MSSP TDE SaaS, Wiz/Falcon pixel-parity, notified-body certification,",
        "Gartner MQ placement, SOAR engine, cloud snapshot create/attach, Falcon Identity SoD,",
        "live admission webhook product, Falco daemon product, GHAS Advanced Security clone.",
        "",
        "**Loop progress:** catalog expanding to E3000 · dedicated next from PROGRESS.json.",
        "",
        "**Count:** 1000 · **Domains:** 20 × 50 · Wave-3 after E1001–E2000 completion.",
        "",
        "**Catalog:** Phase 15 expands catalog to **E0001–E3000** (gate `ENH`, API wave 530; waves 727–740).",
        "",
        "**Loop:** `scripts/ship_enhancement_batch.py` deepens from `docs/ENHANCEMENTS_PROGRESS.json`.",
        "",
        "| Pri | Meaning |",
        "|-----|---------|",
        "| P0 | Highest niche/buyer leverage |",
        "| P1 | Strong competitive or EU deepen |",
        "| P2 | Polish / scale / parity depth |",
        "",
        "| Effort | Meaning |",
        "|--------|---------|",
        "| S | ~1 wave lite pack piece |",
        "| M | multi-endpoint pack slice |",
        "| L | multi-wave theme |",
        "",
    ]
    by_domain = {}
    for it in items:
        by_domain.setdefault(it["domain"], []).append(it)
    for domain, section, _niche in DOMAINS:
        lines.append(f"## {section} (`{domain}`)")
        lines.append("")
        lines.append("| ID | Pri | Eff | Niche | Enhancement |")
        lines.append("|----|-----|-----|-------|-------------|")
        for it in by_domain[domain]:
            lines.append(
                f"| {it['id']} | {it['priority']} | {it['effort']} | {it['niche']} | {it['title']} |"
            )
        lines.append("")
    MD3.write_text("\n".join(lines) + "\n")


def merge_json(new_items):
    root = json.loads(JSON_PATH.read_text())
    existing = [i for i in root["items"] if int(i["n"]) <= 2000]
    merged = existing + new_items
    root["items"] = merged
    root["count"] = len(merged)
    root["version"] = 3
    JSON_PATH.write_text(json.dumps(root, indent=2) + "\n")
    return len(merged)


def update_progress():
    prog = json.loads(PROGRESS.read_text())
    prog["catalogTotal"] = 3000
    prog["gateWave"] = 530
    prog["catalogWave"] = 530
    prog["loopPrompt"] = (
        "Run python3 scripts/ship_enhancement_batch.py --count 3 to deepen the next dedicated "
        "enhancement batches; stop when nextDedicatedE>3000."
    )
    shipped = prog.get("shipped", [])
    if not any(s.get("phase") == 196 and s.get("mode") == "catalog" for s in shipped):
        shipped.append({
            "phase": 196,
            "eFrom": 2001,
            "eTo": 3000,
            "waves": "727-740",
            "mode": "catalog",
            "demo": "wave727-740-enhancement-backlog-catalog-phase15-demo.sh",
            "note": "Third 1000 catalog-active; dedicated deepen from E2001",
        })
        prog["nextPhase"] = 197
        prog["nextWave"] = 741
    prog["shipped"] = shipped
    # nextDedicatedE should remain 2001 if already there
    if int(prog.get("nextDedicatedE", 0)) < 2001:
        prog["nextDedicatedE"] = 2001
    PROGRESS.write_text(json.dumps(prog, indent=2) + "\n")


def main():
    items = generate_items()
    write_md(items)
    total = merge_json(items)
    update_progress()
    print(f"GENERATED E2001-E3000 md={MD3.name} catalog_total={total}")


if __name__ == "__main__":
    main()
