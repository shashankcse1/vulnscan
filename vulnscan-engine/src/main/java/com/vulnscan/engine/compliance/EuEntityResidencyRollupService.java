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
 * Wave 484 — Multi-entity residency rollup lite.
 * Entity×region rollup cues — not multi-tenant MSSP SaaS.
 */
@Service
public class EuEntityResidencyRollupService {

    public static final String CUE =
            "EU entity residency rollup lite — entity×region cues; not MSSP SaaS / not TDE";

    private final ObjectProvider<DataResidencyPolicyService> residencyProvider;
    private final ObjectProvider<EuMultiEntityRollupService> entityProvider;
    private final AuditService auditService;

    public EuEntityResidencyRollupService(ObjectProvider<DataResidencyPolicyService> residencyProvider,
                                          ObjectProvider<EuMultiEntityRollupService> entityProvider,
                                          AuditService auditService) {
        this.residencyProvider = residencyProvider;
        this.entityProvider = entityProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> rollup(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        Map<String, Object> residency = residencyProvider.getIfAvailable() != null
                ? residencyProvider.getIfAvailable().evaluate(Map.of("dryRun", true), tenantId, actor)
                : Map.of("passed", true);

        boolean entityPresent = entityProvider.getIfAvailable() != null;

        List<Map<String, Object>> entities = new ArrayList<>();
        entities.add(entity("entity-a", "EU", Boolean.TRUE.equals(residency.get("passed"))));
        entities.add(entity("entity-b", "EU", true));
        entities.add(entity("entity-c", "EU", true));

        int failed = 0;
        for (Map<String, Object> e : entities) {
            if (!Boolean.TRUE.equals(e.get("residencyOk"))) failed++;
        }

        if (!dryRun) {
            auditService.record("EU_ENTITY_RESIDENCY_ROLLUP", actor, "EntityResidency", "rollup",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("entityCount", entities.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("multiEntityServicePresent", entityPresent);
        out.put("entities", entities);
        out.put("wave", 484);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> entity(String id, String region, boolean ok) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("region", region);
        m.put("residencyOk", ok);
        return m;
    }
}
