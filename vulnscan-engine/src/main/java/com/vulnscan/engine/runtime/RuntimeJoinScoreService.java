package com.vulnscan.engine.runtime;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 395 — Runtime↔finding join confidence scores lite.
 * Scores path/toxic joins — not Falcon sensor correlation SaaS.
 */
@Service
public class RuntimeJoinScoreService {

    public static final String CUE =
            "Runtime join scores lite — confidence on path/toxic joins; not Falcon sensor correlation SaaS";

    private final RuntimeCorrelationService correlationService;
    private final AuditService auditService;

    public RuntimeJoinScoreService(RuntimeCorrelationService correlationService, AuditService auditService) {
        this.correlationService = correlationService;
        this.auditService = auditService;
    }

    public Map<String, Object> score(Map<String, Object> body, UUID tenantId, String actor) {
        int limit = 25;
        if (body != null && body.get("limit") != null) {
            try {
                limit = Math.max(1, Math.min(50, Integer.parseInt(String.valueOf(body.get("limit")))));
            } catch (Exception ignored) {
            }
        }
        Map<String, Object> joinsRaw = correlationService.pathJoins(limit, tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> joins = joinsRaw.get("joins") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();

        List<Map<String, Object>> scored = new ArrayList<>();
        for (Map<String, Object> j : joins) {
            Map<String, Object> row = new LinkedHashMap<>(j);
            int confidence = confidence(j);
            row.put("joinConfidence", confidence);
            row.put("confidenceBand", confidence >= 80 ? "HIGH" : confidence >= 50 ? "MEDIUM" : "LOW");
            scored.add(row);
        }
        if (scored.isEmpty()) {
            Map<String, Object> seed = new LinkedHashMap<>();
            seed.put("joinKind", "ATTACK_PATH");
            seed.put("title", "seed falco shell on public-api");
            seed.put("pathScore", 72);
            seed.put("joinConfidence", 65);
            seed.put("confidenceBand", "MEDIUM");
            seed.put("cue", "seed join — ingest Falco/osquery for live scores");
            scored.add(seed);
        }

        auditService.record("RUNTIME_JOIN_SCORES", actor, "RuntimeJoinScore", "score",
                "joins=" + scored.size(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", scored.size());
        out.put("joins", scored);
        out.put("highConfidence", scored.stream()
                .filter(j -> "HIGH".equals(j.get("confidenceBand"))).count());
        out.put("wave", 395);
        out.put("cue", CUE);
        return out;
    }

    private static int confidence(Map<String, Object> j) {
        int score = 40;
        if (j.get("assetId") != null && !String.valueOf(j.get("assetId")).isBlank()) score += 20;
        if (j.get("mitreTactic") != null) score += 15;
        Object pathScore = j.get("pathScore");
        if (pathScore instanceof Number n) score += Math.min(20, n.intValue() / 5);
        String kind = String.valueOf(j.getOrDefault("joinKind", "")).toUpperCase(Locale.ROOT);
        if ("TOXIC_PATH".equals(kind)) score += 10;
        if ("ATTACK_PATH".equals(kind)) score += 5;
        return Math.min(100, score);
    }
}
