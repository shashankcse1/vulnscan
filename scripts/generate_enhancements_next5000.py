#!/usr/bin/env python3
"""Generate E3001–E8000 (next 5000) and expand catalog to 8000."""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JSON_PATH = ROOT / "vulnscan-engine/src/main/resources/enhancements-1000.json"
MD = ROOT / "docs/ENHANCEMENTS_8000.md"
PROGRESS = ROOT / "docs/ENHANCEMENTS_PROGRESS.json"

DOMAINS = [
    ("EU_CRA", "EU CRA manufacturer evidence (waves 4–8)", "EU-moat"),
    ("EU_NIS2", "EU NIS2 entity & authority (waves 4–8)", "EU-moat"),
    ("EU_DORA", "EU DORA ICT risk & TLPT (waves 4–8)", "EU-moat"),
    ("SOVEREIGN", "Sovereign / air-gap / residency (waves 4–8)", "EU-moat"),
    ("ASPM", "ASPM finding lifecycle (waves 4–8)", "OSS-parity"),
    ("SBOM_SCA", "SBOM / SCA / VEX / license (waves 4–8)", "OSS-parity"),
    ("SUPPLY", "Supply-chain provenance & graph (waves 4–8)", "OSS-parity"),
    ("CSPM_KSPM", "Cloud / K8s posture non-Wiz (waves 4–8)", "OSS-parity"),
    ("RUNTIME", "Runtime correlation non-daemon (waves 4–8)", "OSS-parity"),
    ("CI_DX", "CI / developer experience (waves 4–8)", "OSS-parity"),
    ("POLICY", "Policy-as-code & gates (waves 4–8)", "OSS-parity"),
    ("PORTAL", "Manufacturer / public portal (waves 4–8)", "EU-moat"),
    ("COUNSEL", "Counsel / auditor / authority handoff (waves 4–8)", "EU-moat"),
    ("MSSP_LITE", "Multi-tenant ops no TDE (waves 4–8)", "OSS-parity"),
    ("OPS_PLATFORM", "Operator / control-plane ops (waves 4–8)", "OSS-parity"),
    ("INTEGRATIONS", "Ticketing / notify / forge (waves 4–8)", "OSS-parity"),
    ("DATA_EXPORT", "Export / replay / custody (waves 4–8)", "OSS-parity"),
    ("UI_UX", "UI / workflow / accessibility (waves 4–8)", "OSS-parity"),
    ("PERF_SCALE", "Scale / SLO / reliability (waves 4–8)", "OSS-parity"),
    ("EVAL_BUYER", "Evaluator / procurement niche (waves 4–8)", "EU-moat"),
]

# 25 themes × 10 modifiers = 250 per domain
THEMES = {
    "EU_CRA": [
        "Art.13 checklist", "support-period countdown", "DoC annex", "CVD embargo",
        "SKU readiness", "manufacturer RACI", "security-update publish", "conformity-route",
        "lab dual-control", "market-surveillance", "residual-risk narrative", "Art.11 calendar",
        "Art.14 publish", "Art.21 policy", "product taxonomy", "OEM inheritance",
        "recall decision-tree", "pen-test binder", "DoC QR offline", "buyer questionnaire",
        "CRA vs RED matrix", "industrial OT profile", "consumer IoT profile", "dossier ZIP",
        "freeze gate release",
    ],
    "EU_NIS2": [
        "essential-entity scope", "Art.21 measure", "CSIRT notify", "significant-incident",
        "entity-group rollup", "authority handoff", "supplier criticality", "tabletop drill",
        "management attestation", "cross-border contact", "penalty narrative", "sector energy",
        "sector health", "sector transport", "incident severity", "policy exception",
        "entity classifier", "retention calendar", "ISO27001 crosswalk", "gap burn-down",
        "cyber-hygiene", "incident taxonomy", "dual-language notice", "liaison rota",
        "GA freeze board",
    ],
    "EU_DORA": [
        "ICT risk register", "TLPT scoping", "third-party register", "major-incident clock",
        "concentration risk", "resilience testing", "exit-plan", "ICT criticality",
        "register completeness", "fintech crosswalk", "microenterprise profile", "subcontract depth",
        "incident classification", "testing exception", "board one-pager", "provider diligence",
        "continuity RTO", "CMDB drift", "training attestation", "after-action",
        "policy exception", "provider tier", "portal badge", "testing evidence",
        "exit drill",
    ],
    "SOVEREIGN": [
        "residency boundary", "air-gap sync", "region pin", "offline bundle", "egress deny",
        "sovereign backup", "data classification", "media custody", "allowlist drift",
        "failover tabletop", "key ceremony checklist", "CRL freshness", "residency map",
        "operator runbook", "delete-verify", "exception dual-control", "SBOM quarantine",
        "localization FAQ", "retention calendar", "certificate rotate", "multi-site rollup",
        "buyer diligence", "KPI sparkline", "finding import", "release freeze",
    ],
    "ASPM": [
        "finding ownership", "duplicate cluster", "SLA pause", "suppression expiry",
        "severity override", "ticket sync", "fingerprint collision", "risk-accept",
        "backlog burn-down", "fix-verify", "auto-close review", "tag taxonomy",
        "enrichment trust", "false-positive loop", "lineage graph", "owner load-balance",
        "holiday SLA", "quarantine aging", "family SKU rollup", "CI explainability",
        "counsel handoff", "reopen narrative", "MTTD board", "release freeze",
        "triage RACI",
    ],
    "SBOM_SCA": [
        "SBOM diff noise", "VEX freshness", "license conflict", "publish cadence",
        "reachability explain", "component alias", "EOL calendar", "SPDX validate",
        "quarantine parse", "roundtrip format", "hash-chain verify", "allowlist drift",
        "supplier attestation", "portal badge", "VEX dual-control", "criticality tier",
        "false-positive loop", "notice generator", "family product rollup", "embargo timer",
        "inheritance graph", "import conflict", "license binder", "CVE flood",
        "release freeze",
    ],
    "SUPPLY": [
        "provenance edge", "supplier tier", "graph path noise", "attestation freshness",
        "third-party intake", "concentration heatmap", "exit-plan drill", "inheritance graph",
        "diligence questionnaire", "path deny-list", "collision detector", "incident link",
        "SLA breach", "reachability tabletop", "verify dry-run", "portal badge",
        "multi-hop limit", "contract clause", "training attestation", "KPI board",
        "offline import", "hash ledger", "tag migrate", "criticality CI",
        "auditor replay",
    ],
    "CSPM_KSPM": [
        "posture drift", "namespace ownership", "benchmark gap", "admission dry-run",
        "RBAC overprivilege", "secret-age policy", "resource-quota", "privileged-pod",
        "multi-account rollup", "image provenance", "tag migrate", "exception aging",
        "residency pin CI", "quarantine aging", "asset criticality", "network-policy gap",
        "waive dual-control", "export budget", "tabletop scoring", "platform RACI",
        "false-positive loop", "change CAB", "checksum ledger", "PSA migration",
        "mock drill",
    ],
    "RUNTIME": [
        "ASPM correlation", "alert flood", "process lineage", "correlation confidence",
        "syscall noise", "acknowledge queue", "enrichment trust", "namespace playbook",
        "MTTD board", "offline import", "exception aging", "portal badge",
        "export budget", "counsel binder", "holiday SLA", "false-positive loop",
        "retention calendar", "owner load-balance", "multi-language notice", "CI explain",
        "after-action", "quarantine aging", "family app rollup", "buyer diligence",
        "backlog burn-down",
    ],
    "CI_DX": [
        "PR annotation noise", "cache warm", "fix-hint library", "gate explainability",
        "flaky gate", "policy waive", "monorepo rollup", "runner health",
        "developer SLA", "fix-verify evidence", "ownership suggest", "training attestation",
        "exception aging", "tabletop inject", "portal badge", "export budget",
        "counsel stubs", "false-positive loop", "retention calendar", "multi-language",
        "app-team RACI", "tag migrate", "checksum ledger", "after-action",
        "fix-hint A/B",
    ],
    "POLICY": [
        "policy pack pin", "failOn explain", "exception dual-control", "Rego noise",
        "alias collision", "waive analytics", "ENH range planner", "pack import conflict",
        "Kyverno conflict", "gate holiday SLA", "portal badge", "export budget",
        "counsel binder", "owner load-balance", "exception aging", "multi-language",
        "platform RACI", "tag migrate", "checksum ledger", "training attestation",
        "after-action", "quarantine aging", "buyer diligence", "runtime correlation",
        "readiness freeze",
    ],
    "PORTAL": [
        "public badge stale", "language pack", "customer notice", "DoC QR freshness",
        "CVD public status", "SBOM publish link", "support badge sync", "visit sparkline",
        "offline cache", "SKU family rollup", "publish dual-control", "tabletop inject",
        "FAQ localization", "export budget", "counsel stubs", "false-positive loop",
        "retention calendar", "portal ops RACI", "tag migrate", "checksum ledger",
        "training attestation", "after-action", "quarantine aging", "buyer diligence",
        "readiness freeze",
    ],
    "COUNSEL": [
        "binder version pin", "authority Q&A", "privilege log", "handoff ZIP",
        "work-product marker", "matter rollup", "redaction checklist", "liaison rota",
        "NIS2/DORA selector", "chain-of-custody", "approve dual-control", "tabletop inject",
        "export retention", "portal badge", "false-positive loop", "multi-language",
        "liaison RACI", "tag migrate", "checksum ledger", "training attestation",
        "after-action", "quarantine aging", "buyer diligence", "holiday SLA",
        "readiness freeze",
    ],
    "MSSP_LITE": [
        "tenant template share", "isolation checklist", "quota budget", "onboard KPI",
        "no-TDE honest gap", "air-gap profile", "residency per tenant", "invite dual-control",
        "managed ops RACI", "template conflict", "rollup sparkline", "tabletop inject",
        "export budget", "portal badge", "false-positive loop", "retention calendar",
        "multi-language", "tag migrate", "checksum ledger", "training attestation",
        "after-action", "quarantine aging", "buyer diligence", "holiday SLA",
        "readiness freeze",
    ],
    "OPS_PLATFORM": [
        "runbook freshness", "upgrade freeze", "connector health", "backup verify",
        "error budget", "secret rotate", "capacity planner", "rollback dry-run",
        "on-call rota", "config drift", "tabletop inject", "export budget",
        "portal badge", "false-positive loop", "retention calendar", "multi-language",
        "platform RACI", "tag migrate", "checksum ledger", "training attestation",
        "after-action", "quarantine aging", "buyer diligence", "holiday SLA",
        "readiness freeze",
    ],
    "INTEGRATIONS": [
        "ticket field-map", "notify flood", "forge webhook", "custom-field catalog",
        "channel allowlist", "secret-redact", "PR annotation", "sync conflict",
        "delivery lag", "reopen queue", "tabletop inject", "export budget",
        "portal badge", "false-positive loop", "retention calendar", "multi-language",
        "responder RACI", "tag migrate", "checksum ledger", "training attestation",
        "after-action", "quarantine aging", "buyer diligence", "holiday SLA",
        "readiness freeze",
    ],
    "DATA_EXPORT": [
        "custody hash-chain", "replay window", "export redaction", "restore integrity",
        "format roundtrip", "retention exception", "air-gap bundle", "volume sparkline",
        "snapshot drift", "archivists RACI", "release dual-control", "tabletop inject",
        "size budget", "portal badge", "false-positive loop", "multi-language",
        "tag migrate", "checksum ledger", "training attestation", "after-action",
        "quarantine aging", "buyer diligence", "holiday SLA", "offline verify",
        "readiness freeze",
    ],
    "UI_UX": [
        "keyboard path", "wizard abandon", "contrast CI", "screen-reader path",
        "focus-trap", "empty-state", "progress resume", "density preference",
        "theme template", "WCAG gap", "dual-control step", "tabletop inject",
        "export budget", "portal badge", "false-positive loop", "retention calendar",
        "multi-language", "product ops RACI", "tag migrate", "checksum ledger",
        "training attestation", "after-action", "quarantine aging", "buyer diligence",
        "readiness freeze",
    ],
    "PERF_SCALE": [
        "error-budget burn", "lab capacity", "latency p99", "queue depth",
        "cache hit-rate", "DB pool", "batch window", "horizontal lab",
        "cost board lite", "burn-alert narrative", "breach dual-control", "tabletop inject",
        "export budget", "portal badge", "false-positive loop", "retention calendar",
        "multi-language", "SRE RACI", "tag migrate", "checksum ledger",
        "training attestation", "after-action", "quarantine aging", "buyer diligence",
        "readiness freeze",
    ],
    "EVAL_BUYER": [
        "RFP annex fill", "scorecard sparkline", "procurement FAQ", "ROI calculator",
        "reference-call", "export-control FAQ", "bug-bounty scope", "public-sector annex",
        "diligence pack", "cycle-time KPI", "sign dual-control", "tabletop inject",
        "export budget", "portal badge", "false-positive loop", "retention calendar",
        "multi-language", "diligence RACI", "tag migrate", "checksum ledger",
        "training attestation", "after-action", "quarantine aging", "holiday SLA",
        "readiness freeze",
    ],
}

MODS = [
    "batch-A deepen cues",
    "batch-B completeness CI",
    "batch-C dual-control queue",
    "batch-D auditor replay pack",
    "batch-E release-train freeze",
    "batch-F KPI sparkline export",
    "batch-G exception aging board",
    "batch-H quarantine alerts",
    "batch-I counsel Q&A stubs",
    "batch-J GA readiness freeze",
]


def pri_effort(i: int) -> tuple[str, str]:
    if i < 60:
        return "P0", "SML"[i % 3]
    if i < 160:
        return "P1", "SML"[i % 3]
    return "P2", "SML"[i % 3]


def generate_items(start_n: int = 3001, count: int = 5000):
    per_domain = count // len(DOMAINS)
    assert per_domain == 250
    items = []
    n = start_n
    for domain, _section, niche in DOMAINS:
        themes = THEMES[domain]
        assert len(themes) == 25, f"{domain} themes={len(themes)}"
        assert len(MODS) == 10
        idx = 0
        for theme in themes:
            for mod in MODS:
                pri, eff = pri_effort(idx)
                items.append({
                    "id": f"E{n:04d}" if n < 10000 else f"E{n:05d}",
                    "n": n,
                    "priority": pri,
                    "effort": eff,
                    "niche": niche,
                    "title": f"[{domain}] {theme} {mod}",
                    "domain": domain,
                    "shippedDedicated": False,
                    "status": "catalog",
                    "wave": 4 + (idx // 50),  # rough sub-wave
                })
                # Fix id format: E3001 is 4 digits until E9999; E10000 would be 5
                items[-1]["id"] = f"E{n:04d}"
                n += 1
                idx += 1
        assert idx == 250, idx
    assert len(items) == count, len(items)
    assert n == start_n + count
    return items


def write_md(items):
    lines = [
        "# VulnScan — next 5000 niche enhancements (E3001–E8000)",
        "",
        "Append-only waves 4–8 of **implementable** enhancements deepening VulnScan's niche",
        "(self-hosted EU CRA/NIS2/DORA evidence control plane over OSS sensors).",
        "",
        "**Not in scope as product claims (hard skips):** ENISA live filing, eIDAS/HSM/Rekor product,",
        "Harbor blob daemon, MSSP TDE SaaS, Wiz/Falcon pixel-parity, notified-body certification,",
        "Gartner MQ placement, SOAR engine, cloud snapshot create/attach, Falcon Identity SoD,",
        "live admission webhook product, Falco daemon product, GHAS Advanced Security clone.",
        "",
        "**Loop progress:** catalog expanding to E8000 · dedicated next from PROGRESS.json.",
        "",
        "**Count:** 5000 · **Domains:** 20 × 250 · After E0001–E3000 completion.",
        "",
        "**Catalog:** Phase 16 expands catalog to **E0001–E8000** (gate `ENH`, API wave 530; waves 833–846).",
        "",
        "**Loop:** `scripts/ship_enhancement_batch.py` deepens from `docs/ENHANCEMENTS_PROGRESS.json`.",
        "",
        "| Pri | Meaning |",
        "|-----|---------|",
        "| P0 | Highest niche/buyer leverage |",
        "| P1 | Strong competitive or EU deepen |",
        "| P2 | Polish / scale / parity depth |",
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
    MD.write_text("\n".join(lines) + "\n")


def merge_json(new_items):
    root = json.loads(JSON_PATH.read_text())
    existing = [i for i in root["items"] if int(i["n"]) <= 3000]
    # keep prior dedicated flags on existing
    merged = existing + new_items
    root["items"] = merged
    root["count"] = len(merged)
    root["version"] = 4
    root.pop("completion", None)
    JSON_PATH.write_text(json.dumps(root, indent=2) + "\n")
    return len(merged)


def update_progress():
    prog = json.loads(PROGRESS.read_text())
    prog["catalogTotal"] = 8000
    prog["gateWave"] = 530
    prog["catalogWave"] = 530
    prog["allListsComplete"] = False
    prog["loopPrompt"] = (
        "Run python3 scripts/ship_enhancement_batch.py --count 10 to deepen the next dedicated "
        "enhancement batches; stop when nextDedicatedE>8000."
    )
    shipped = prog.get("shipped", [])
    if not any(s.get("phase") == 289 and s.get("mode") == "catalog" for s in shipped):
        shipped.append({
            "phase": 289,
            "eFrom": 3001,
            "eTo": 8000,
            "waves": "833-846",
            "mode": "catalog",
            "demo": "wave833-846-enhancement-backlog-catalog-phase16-demo.sh",
            "note": "Next 5000 catalog-active; dedicated deepen from E3001",
        })
        prog["nextPhase"] = 290
        prog["nextWave"] = 847
    if int(prog.get("nextDedicatedE", 0)) < 3001:
        prog["nextDedicatedE"] = 3001
    prog["shipped"] = shipped
    PROGRESS.write_text(json.dumps(prog, indent=2) + "\n")


def main():
    for domain, themes in THEMES.items():
        assert len(themes) == 25, f"{domain}: {len(themes)}"
        assert len(set(themes)) == 25, f"{domain} duplicate themes"
    items = generate_items()
    titles = [i["title"] for i in items]
    assert len(titles) == len(set(titles)), "duplicate titles"
    write_md(items)
    total = merge_json(items)
    update_progress()
    print(f"GENERATED E3001-E8000 md={MD.name} catalog_total={total}")


if __name__ == "__main__":
    main()
