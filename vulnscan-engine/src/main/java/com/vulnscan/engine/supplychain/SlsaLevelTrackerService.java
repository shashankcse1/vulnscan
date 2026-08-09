package com.vulnscan.engine.supplychain;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 367 — SLSA level tracker lite.
 * Per-subject level board on top of SlsaVerifierService — not Sigstore Rekor SaaS.
 */
@Service
public class SlsaLevelTrackerService {

    public static final String CUE =
            "SLSA level tracker lite — per-subject level board; not Sigstore Rekor / not Fulcio SaaS";

    private final ObjectProvider<SlsaVerifierService> verifierProvider;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> subjects = new ConcurrentHashMap<>();

    public SlsaLevelTrackerService(ObjectProvider<SlsaVerifierService> verifierProvider,
                                   AuditService auditService) {
        this.verifierProvider = verifierProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> items = new ArrayList<>();
        SlsaVerifierService verifier = verifierProvider.getIfAvailable();
        if (verifier != null) {
            try {
                Map<String, Object> summary = verifier.summary(50);
                Object list = summary.get("items");
                if (list instanceof List<?> l) {
                    for (Object o : l) {
                        if (!(o instanceof Map<?, ?> m)) continue;
                        Map<String, Object> row = trackFrom(m);
                        items.add(row);
                    }
                }
            } catch (Exception ignored) {
            }
        }
        if (forceSeed && items.isEmpty()) {
            items.addAll(seed());
        }
        if (!dryRun) {
            for (Map<String, Object> row : items) {
                subjects.put(String.valueOf(row.get("subject")), row);
            }
            auditService.record("SLSA_LEVEL_TRACKER_SYNC", actor, "SlsaLevelTracker", "sync",
                    "subjects=" + items.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("count", items.size());
        out.put("items", dryRun ? items : new ArrayList<>(subjects.values()));
        out.put("wave", 367);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId) {
        int minLevel = intOr(body, "minLevel", 2);
        if (subjects.isEmpty()) {
            for (Map<String, Object> s : seed()) subjects.putIfAbsent(String.valueOf(s.get("subject")), s);
        }
        List<Map<String, Object>> items = new ArrayList<>();
        int below = 0;
        Map<String, Long> byLevel = new LinkedHashMap<>();
        for (int i = 0; i <= 4; i++) byLevel.put("L" + i, 0L);
        for (Map<String, Object> s : subjects.values()) {
            int level = ((Number) s.getOrDefault("slsaLevel", 0)).intValue();
            byLevel.merge("L" + Math.max(0, Math.min(4, level)), 1L, Long::sum);
            Map<String, Object> row = new LinkedHashMap<>(s);
            boolean ok = level >= minLevel;
            row.put("meetsMin", ok);
            if (!ok) below++;
            items.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("minLevel", minLevel);
        out.put("subjectCount", items.size());
        out.put("belowMin", below);
        out.put("passed", below == 0 && !items.isEmpty());
        out.put("byLevel", byLevel);
        out.put("items", items);
        out.put("wave", 367);
        out.put("cue", CUE);
        out.put("euArticleTags", List.of("CRA-Art13", "CRA-Art20"));
        return out;
    }

    private static Map<String, Object> trackFrom(Map<?, ?> m) {
        Map<String, Object> row = new LinkedHashMap<>();
        Object subject = m.get("subject");
        if (subject == null) subject = m.get("digest");
        if (subject == null) subject = m.get("id");
        row.put("subject", subject == null ? "unknown" : String.valueOf(subject));
        int level = 0;
        if (m.get("slsaLevelCue") instanceof Number n) level = n.intValue();
        else if (m.get("slsaLevel") instanceof Number n) level = n.intValue();
        row.put("slsaLevel", level);
        row.put("builder", m.get("builder"));
        Object verified = m.get("verified") != null ? m.get("verified") : m.get("passed");
        row.put("verified", verified);
        row.put("updatedAt", Instant.now().toString());
        row.put("source", "VERIFIER");
        return row;
    }

    private static List<Map<String, Object>> seed() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(subj("sha256:aaa111", 3, "github-actions", true));
        list.add(subj("sha256:bbb222", 2, "gitlab-ci", true));
        list.add(subj("sha256:ccc333", 1, "unknown", false));
        list.add(subj("pkg:maven/com.example/api@1.2.0", 2, "github-actions", true));
        return list;
    }

    private static Map<String, Object> subj(String subject, int level, String builder, boolean verified) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("subject", subject);
        m.put("slsaLevel", level);
        m.put("builder", builder);
        m.put("verified", verified);
        m.put("updatedAt", Instant.now().toString());
        m.put("source", "SEED");
        return m;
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
