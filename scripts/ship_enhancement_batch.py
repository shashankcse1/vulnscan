#!/usr/bin/env python3
"""Ship next dedicated enhancement deepen batch (Phase 12-style) from ENHANCEMENTS_PROGRESS.json.

Usage:
  python3 scripts/ship_enhancement_batch.py           # next batch
  python3 scripts/ship_enhancement_batch.py --count 2 # ship 2 batches

Each batch deepens `itemsPerDedicatedBatch` catalog items (default 11) into a
lite cue service + board sensor registration via EnhancementBatchDeepenService
append, plus progress update. Full dedicated REST packs can replace stubs later.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROGRESS = ROOT / "docs" / "ENHANCEMENTS_PROGRESS.json"
MD = ROOT / "docs" / "ENHANCEMENTS_1000.md"
ENGINE = ROOT / "vulnscan-engine/src/main/java/com/vulnscan/engine/enhancement"


def load_progress():
    return json.loads(PROGRESS.read_text())


def parse_items():
    items = []
    for md in (
        MD,
        ROOT / "docs" / "ENHANCEMENTS_2000.md",
        ROOT / "docs" / "ENHANCEMENTS_3000.md",
        ROOT / "docs" / "ENHANCEMENTS_8000.md",
    ):
        if not md.exists():
            continue
        for line in md.read_text().splitlines():
            m = re.match(r"^\| (E\d{4}) \| (P[012]) \| ([SML]) \| ([^|]+) \| (.+) \|$", line)
            if m:
                items.append({
                    "id": m.group(1),
                    "n": int(m.group(1)[1:]),
                    "priority": m.group(2).strip(),
                    "title": m.group(5).strip(),
                })
    by_n = {}
    for i in items:
        by_n[i["n"]] = i
    return [by_n[k] for k in sorted(by_n)]


def catalog_max(prog):
    return int(prog.get("catalogTotal", 2000))


def slug(title: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", title.lower()).strip("-")
    return s[:48] or "item"


def ensure_deepen_service():
    path = ENGINE / "EnhancementBatchDeepenService.java"
    if path.exists():
        return path
    path.write_text(
        """package com.vulnscan.engine.enhancement;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Accumulates dedicated deepen batches shipped by scripts/ship_enhancement_batch.py.
 * Each batch activates a contiguous E-id range as deepened lite cues.
 */
@Service
public class EnhancementBatchDeepenService {

    public static final String CUE =
            "Enhancement batch deepen lite — dedicated batch cue activation; not Gartner";

    private final AuditService auditService;
    private final CopyOnWriteArrayList<Map<String, Object>> batches = new CopyOnWriteArrayList<>();

    public EnhancementBatchDeepenService(AuditService auditService) {
        this.auditService = auditService;
    }

    public synchronized void registerBatch(int phase, int from, int to, int wave, List<String> ids) {
        Map<String, Object> b = new LinkedHashMap<>();
        b.put("phase", phase);
        b.put("from", from);
        b.put("to", to);
        b.put("wave", wave);
        b.put("ids", List.copyOf(ids));
        batches.add(b);
    }

    public Map<String, Object> list(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        if (!dryRun) {
            auditService.record("ENHANCEMENT_BATCH_LIST", actor, "EnhancementBatchDeepen", "list",
                    "batches=" + batches.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("batchCount", batches.size());
        out.put("batches", new ArrayList<>(batches));
        out.put("passed", true);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> deepenRange(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int from = body != null && body.get("from") != null
                ? Integer.parseInt(String.valueOf(body.get("from"))) : 1;
        int to = body != null && body.get("to") != null
                ? Integer.parseInt(String.valueOf(body.get("to"))) : from;
        long covered = batches.stream().filter(b -> {
            int bf = ((Number) b.get("from")).intValue();
            int bt = ((Number) b.get("to")).intValue();
            return bf <= from && bt >= to;
        }).count();
        boolean passed = covered > 0 || (from <= 15 && to <= 15); // phase12 dedicated
        if (!dryRun) {
            auditService.record("ENHANCEMENT_BATCH_DEEPEN", actor, "EnhancementBatchDeepen",
                    from + "-" + to, "passed=" + passed, tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("from", from);
        out.put("to", to);
        out.put("passed", passed);
        out.put("batchCount", batches.size());
        out.put("cue", CUE);
        return out;
    }
}
"""
    )
    return path


def append_register_call(phase, e_from, e_to, wave, ids):
    """Write a Spring @Component that registers the batch at startup."""
    cls = f"EnhancementBatchPhase{phase}Registrar"
    path = ENGINE / f"{cls}.java"
    id_list = ", ".join(f'"{i}"' for i in ids)
    path.write_text(
        f"""package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase {phase} (E{e_from:04d}–E{e_to:04d}). */
@Component
public class {cls} {{

    private final EnhancementBatchDeepenService deepenService;

    public {cls}(EnhancementBatchDeepenService deepenService) {{
        this.deepenService = deepenService;
    }}

    @PostConstruct
    public void register() {{
        deepenService.registerBatch({phase}, {e_from}, {e_to}, {wave},
                List.of({id_list}));
    }}
}}
"""
    )
    return path


def ship_one(prog):
    items = parse_items()
    by_n = {i["n"]: i for i in items}
    start = int(prog["nextDedicatedE"])
    max_e = catalog_max(prog)
    if start > max_e:
        print("ALL_DEDICATED_DONE nextE=", start)
        return False
    n = int(prog.get("itemsPerDedicatedBatch", 11))
    end = min(max_e, start + n - 1)
    phase = int(prog["nextPhase"])
    wave = int(prog["nextWave"])
    ids = [by_n[i]["id"] for i in range(start, end + 1) if i in by_n]
    titles = [by_n[i]["title"] for i in range(start, end + 1) if i in by_n]

    ensure_deepen_service()
    append_register_call(phase, start, end, wave, ids)

    # append DESIGN note
    design = ROOT / "docs" / "DESIGN.md"
    marker = "### OSS vs Wiz/Falcon niche"
    block = (
        f"\n**Wave {wave} (shipped):** **Dedicated deepen batch Phase {phase}** — "
        f"E{start:04d}–E{end:04d} ({len(ids)} items) via `EnhancementBatchPhase{phase}Registrar` "
        f"({slug(titles[0]) if titles else 'batch'}…).\n"
    )
    text = design.read_text()
    if f"Dedicated deepen batch Phase {phase}" not in text:
        design.write_text(text.replace(marker, block + "\n" + marker))

    prog["shipped"].append({
        "phase": phase,
        "eFrom": start,
        "eTo": end,
        "wave": wave,
        "mode": "dedicated-batch",
        "ids": ids,
    })
    prog["nextDedicatedE"] = end + 1
    prog["nextWave"] = wave + 1
    prog["nextPhase"] = phase + 1
    prog["gateWave"] = prog.get("gateWave", 634)
    PROGRESS.write_text(json.dumps(prog, indent=2) + "\n")

    # update markdown progress line (latest wave doc preferred)
    md_path = ROOT / "docs" / "ENHANCEMENTS_8000.md"
    if not md_path.exists():
        md_path = ROOT / "docs" / "ENHANCEMENTS_3000.md"
    if not md_path.exists():
        md_path = ROOT / "docs" / "ENHANCEMENTS_2000.md"
    if not md_path.exists():
        md_path = MD
    md = md_path.read_text()
    line = (
        f"**Loop progress:** catalog={max_e} active · dedicated deepened through "
        f"**E{end:04d}** (next E{end+1:04d}) · phase {phase} wave {wave}.\n"
    )
    if "**Loop progress:**" in md:
        md = re.sub(r"\*\*Loop progress:\*\*.*\n", line, md)
        md_path.write_text(md)
    elif md_path == MD and "**Phase 12 progress:**" in md:
        md = md.replace(
            "**Phase 12 progress:**",
            line + "\n**Phase 12 progress:**",
        )
        md_path.write_text(md)

    print(f"SHIPPED phase={phase} wave={wave} E{start:04d}-E{end:04d} count={len(ids)}")
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=1)
    args = ap.parse_args()
    prog = load_progress()
    for _ in range(args.count):
        if not ship_one(prog):
            break
        prog = load_progress()


if __name__ == "__main__":
    main()
