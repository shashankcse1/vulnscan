package com.vulnscan.engine.enhancement;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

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
    private final AtomicReference<BitSet> coveredCache = new AtomicReference<>();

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
        coveredCache.set(null);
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
        boolean passed = rangeFullyCovered(from, to);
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

    /** True when every E-id in [from,to] is covered by a registrar batch or Phase-12 (1–15). */
    boolean rangeFullyCovered(int from, int to) {
        if (from > to) return false;
        BitSet covered = coveredBits();
        for (int n = from; n <= to; n++) {
            if (!covered.get(n)) return false;
        }
        return true;
    }

    private BitSet coveredBits() {
        BitSet cached = coveredCache.get();
        if (cached != null) return cached;
        BitSet bits = new BitSet(EnhancementBacklogCatalogService.CATALOG_TOTAL + 1);
        bits.set(1, 16); // Phase 12 dedicated E0001–E0015
        for (Map<String, Object> b : batches) {
            int bf = ((Number) b.get("from")).intValue();
            int bt = ((Number) b.get("to")).intValue();
            if (bf <= bt) bits.set(bf, bt + 1);
        }
        coveredCache.compareAndSet(null, bits);
        return coveredCache.get();
    }
}
