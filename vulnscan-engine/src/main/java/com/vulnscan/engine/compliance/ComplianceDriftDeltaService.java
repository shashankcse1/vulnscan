package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.ComplianceSnapshotEntity;
import com.vulnscan.core.repository.ComplianceSnapshotRepository;
import com.vulnscan.engine.cnapp.CompliancePackService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 13 — compliance pack drift deltas (snapshot vs previous), DefectDojo/OSCAL-lite style.
 */
@Service
public class ComplianceDriftDeltaService {

    private final CompliancePackService compliancePackService;
    private final ComplianceSnapshotRepository snapshotRepository;

    public ComplianceDriftDeltaService(CompliancePackService compliancePackService,
                                       ComplianceSnapshotRepository snapshotRepository) {
        this.compliancePackService = compliancePackService;
        this.snapshotRepository = snapshotRepository;
    }

    @Transactional
    public Map<String, Object> captureAndDiff(UUID tenantId) {
        Map<String, Object> summary = compliancePackService.summary();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> packs = (List<Map<String, Object>>) summary.getOrDefault("frameworks",
                summary.getOrDefault("packs", List.of()));
        if (packs == null) packs = List.of();

        List<Map<String, Object>> deltas = new ArrayList<>();
        Instant now = Instant.now();
        for (Map<String, Object> pack : packs) {
            String packId = String.valueOf(pack.getOrDefault("id",
                    pack.getOrDefault("packId", pack.getOrDefault("name", "unknown"))));
            String name = String.valueOf(pack.getOrDefault("name", packId));
            int pass = num(pack, "passed", "pass", "passCount");
            int fail = num(pack, "failed", "fail", "failCount");
            int score = num(pack, "score", "complianceScore", "scorePercent");
            if (score == 0 && (pass + fail) > 0) {
                score = (int) Math.round(100.0 * pass / (pass + fail));
            }

            List<ComplianceSnapshotEntity> prevList = snapshotRepository.findByPackIdOrderByCapturedAtDesc(packId);
            Integer prevScore = prevList.isEmpty() ? null : prevList.get(0).getScore();
            Integer prevFail = prevList.isEmpty() ? null : prevList.get(0).getFailCount();

            ComplianceSnapshotEntity snap = new ComplianceSnapshotEntity();
            snap.setId(UUID.randomUUID());
            snap.setTenantId(tenantId);
            snap.setPackId(packId);
            snap.setPackName(name);
            snap.setPassCount(pass);
            snap.setFailCount(fail);
            snap.setScore(score);
            snap.setCapturedAt(now);
            snapshotRepository.save(snap);

            Map<String, Object> delta = new LinkedHashMap<>();
            delta.put("packId", packId);
            delta.put("name", name);
            delta.put("score", score);
            delta.put("pass", pass);
            delta.put("fail", fail);
            delta.put("previousScore", prevScore);
            delta.put("previousFail", prevFail);
            delta.put("scoreDelta", prevScore == null ? 0 : score - prevScore);
            delta.put("failDelta", prevFail == null ? 0 : fail - prevFail);
            delta.put("direction", prevScore == null ? "BASELINE"
                    : score > prevScore ? "IMPROVED" : score < prevScore ? "REGRESSED" : "FLAT");
            deltas.add(delta);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("capturedAt", now.toString());
        out.put("deltas", deltas);
        out.put("count", deltas.size());
        out.put("summary", summary);
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "Compliance drift deltas vs last snapshot — not continuous GRC SaaS");
        return out;
    }

    public Map<String, Object> history(int limit) {
        int cap = Math.max(1, Math.min(limit, 200));
        List<Map<String, Object>> rows = new ArrayList<>();
        for (ComplianceSnapshotEntity e : snapshotRepository.findTop200ByOrderByCapturedAtDesc()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("packId", e.getPackId());
            row.put("name", e.getPackName());
            row.put("score", e.getScore());
            row.put("pass", e.getPassCount());
            row.put("fail", e.getFailCount());
            row.put("capturedAt", e.getCapturedAt() == null ? null : e.getCapturedAt().toString());
            rows.add(row);
            if (rows.size() >= cap) break;
        }
        return Map.of("snapshots", rows, "count", rows.size());
    }

    private static int num(Map<String, Object> m, String... keys) {
        for (String k : keys) {
            Object v = m.get(k);
            if (v instanceof Number n) return n.intValue();
            if (v != null) {
                try {
                    return Integer.parseInt(String.valueOf(v));
                } catch (NumberFormatException ignored) {
                }
            }
        }
        return 0;
    }
}
