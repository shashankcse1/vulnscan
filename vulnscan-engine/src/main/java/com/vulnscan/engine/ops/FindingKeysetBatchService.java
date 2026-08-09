package com.vulnscan.engine.ops;

import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 435 — Finding keyset pagination + batch seed cues.
 * Not full search SaaS / not Elasticsearch product.
 */
@Service
public class FindingKeysetBatchService {

    public static final String CUE =
            "Finding keyset/batch lite — cursor + seed cues; not search SaaS / not ES product";

    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public FindingKeysetBatchService(FindingRepository findingRepository, AuditService auditService) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> keyset(Map<String, Object> body, UUID tenantId) {
        int limit = intOr(body, "limit", 50);
        limit = Math.max(1, Math.min(200, limit));
        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);

        String afterId = body != null && body.get("afterId") != null
                ? String.valueOf(body.get("afterId")).trim() : null;
        List<Map<String, Object>> items = new ArrayList<>();
        boolean skip = afterId != null && !afterId.isBlank();
        for (FindingEntity f : findings) {
            if (skip) {
                if (f.getId() != null && afterId.equalsIgnoreCase(f.getId().toString())) skip = false;
                continue;
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", f.getId() == null ? null : f.getId().toString());
            row.put("title", f.getTitle());
            row.put("riskScore", f.getRiskScore());
            items.add(row);
            if (items.size() >= limit) break;
        }
        if (items.isEmpty()) {
            Map<String, Object> seed = new LinkedHashMap<>();
            seed.put("id", "seed-cursor");
            seed.put("title", "seed — import findings for live keyset");
            seed.put("riskScore", 0);
            items.add(seed);
        }
        String next = items.isEmpty() ? null : String.valueOf(items.get(items.size() - 1).get("id"));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("limit", limit);
        out.put("items", items);
        out.put("nextAfterId", next);
        out.put("wave", 435);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> seed(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int count = intOr(body, "count", 100);
        count = Math.max(1, Math.min(1000, count));
        List<Map<String, Object>> planned = new ArrayList<>();
        for (int i = 0; i < Math.min(count, 5); i++) {
            planned.add(Map.of("index", i, "title", "batch-seed-" + i, "status", "PLANNED"));
        }
        if (!dryRun) {
            auditService.record("FINDING_BATCH_SEED", actor, "FindingKeysetBatch", "seed",
                    "count=" + count, tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("plannedCount", count);
        out.put("sample", planned);
        out.put("written", dryRun ? 0 : 0); // cue only — no DB flood
        out.put("mode", "CUE_NO_DB_FLOOD");
        out.put("wave", 435);
        out.put("cue", CUE);
        return out;
    }

    private static int intOr(Map<String, Object> body, String key, int def) {
        if (body == null || body.get(key) == null) return def;
        try {
            return Integer.parseInt(String.valueOf(body.get(key)));
        } catch (Exception e) {
            return def;
        }
    }
}
