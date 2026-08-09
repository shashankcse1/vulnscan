package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 430 — EU multi-entity rollup lite.
 * Joins NIS2 entities × CRA products × readiness — not national registry SaaS / not ISMS.
 */
@Service
public class EuMultiEntityRollupService {

    public static final String CUE =
            "EU multi-entity rollup lite — entity×product×readiness cues; not national registry / not ISMS";

    private final ObjectProvider<Nis2EntityRegistryService> entityProvider;
    private final ObjectProvider<EuEvidenceCompletenessService> completenessProvider;
    private final AuditService auditService;

    public EuMultiEntityRollupService(ObjectProvider<Nis2EntityRegistryService> entityProvider,
                                      ObjectProvider<EuEvidenceCompletenessService> completenessProvider,
                                      AuditService auditService) {
        this.entityProvider = entityProvider;
        this.completenessProvider = completenessProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> entities = seedEntities();
        Nis2EntityRegistryService registry = entityProvider.getIfAvailable();
        Map<String, Object> registryCue = new LinkedHashMap<>();
        registryCue.put("available", registry != null);

        EuEvidenceCompletenessService scorer = completenessProvider.getIfAvailable();
        Integer overall = null;
        if (scorer != null) {
            try {
                Map<String, Object> score = scorer.score(Map.of("dryRun", true), tenantId, actor);
                Object p = score.get("overallPercent");
                if (p instanceof Number n) overall = n.intValue();
            } catch (Exception ignored) {
            }
        }

        int gaps = 0;
        for (Map<String, Object> e : entities) {
            int score = e.get("readinessPercent") instanceof Number n ? n.intValue() : 0;
            if (score < 70) {
                gaps++;
                e.put("status", "GAP");
            } else {
                e.put("status", "OK");
            }
        }

        if (!dryRun) {
            auditService.record("EU_MULTI_ENTITY_ROLLUP", actor, "EuMultiEntityRollup", "board",
                    "entities=" + entities.size() + " gaps=" + gaps, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("entityCount", entities.size());
        out.put("gapCount", gaps);
        out.put("passed", gaps == 0);
        out.put("entities", entities);
        out.put("registry", registryCue);
        out.put("portfolioCompletenessPercent", overall);
        out.put("wave", 430);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> board = board(body, tenantId, actor);
        Map<String, Object> out = new LinkedHashMap<>(board);
        out.put("synced", !(body != null && Boolean.parseBoolean(String.valueOf(body.get("dryRun")))));
        return out;
    }

    private static List<Map<String, Object>> seedEntities() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(entity("ent-de-ess", "Lab DE Essential", "DE", "ESSENTIAL", 74, "CRA product line A"));
        list.add(entity("ent-fr-imp", "Lab FR Important", "FR", "IMPORTANT", 68, "CRA product line B"));
        list.add(entity("ent-nl-fi", "Lab NL FI", "NL", "DORA-FI", 81, "ICT third-party register"));
        return list;
    }

    private static Map<String, Object> entity(String id, String name, String ms, String classif,
                                              int readiness, String productCue) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("name", name);
        m.put("memberState", ms);
        m.put("classification", classif);
        m.put("readinessPercent", readiness);
        m.put("productCue", productCue);
        return m;
    }
}
