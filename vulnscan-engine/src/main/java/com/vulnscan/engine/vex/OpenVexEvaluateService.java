package com.vulnscan.engine.vex;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.CraNis2EvidenceService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 341 — OpenVEX evaluate lite → CRA Art.20 evidence.
 * Catalog VEX statements → SBOM/VEX obligation cues — not OpenVEX SaaS / not notified-body.
 */
@Service
public class OpenVexEvaluateService {

    public static final String CUE =
            "OpenVEX evaluate lite — catalog statement heuristics; not OpenVEX SaaS / not notified-body";

    private final OpenVexCatalogSyncService catalogSync;
    private final ObjectProvider<CraNis2EvidenceService> craEvidenceProvider;
    private final AuditService auditService;

    public OpenVexEvaluateService(OpenVexCatalogSyncService catalogSync,
                                  ObjectProvider<CraNis2EvidenceService> craEvidenceProvider,
                                  AuditService auditService) {
        this.catalogSync = catalogSync;
        this.craEvidenceProvider = craEvidenceProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        ensureCatalog(tenantId, actor, forceSeed);

        Map<String, Object> listed = catalogSync.listStatements(tenantId, null, null, null, 200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> statements = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());

        List<Map<String, Object>> actionable = new ArrayList<>();
        int skip = 0;
        for (Map<String, Object> s : statements) {
            String status = String.valueOf(s.getOrDefault("status", "")).toLowerCase(Locale.ROOT);
            if ("not_affected".equals(status) || "fixed".equals(status) || "false_positive".equals(status)) {
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("statementId", s.getOrDefault("remoteId", s.get("id")));
                f.put("vulnerability", s.get("vulnerability"));
                f.put("status", status);
                f.put("justification", s.get("justification"));
                f.put("productId", s.get("productId"));
                f.put("evaluatedAt", Instant.now().toString());
                actionable.add(f);
            } else {
                skip++;
            }
        }

        if (!dryRun) {
            auditService.record("OPENVEX_EVALUATE", actor, "OpenVexEvaluate", null,
                    "actionable=" + actionable.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "catalog-eval");
        out.put("evaluated", statements.size());
        out.put("actionable", actionable.size());
        out.put("skipped", skip);
        out.put("actionableStatements", actionable);
        out.put("wave", 341);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> evidenceFromOpenVex(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> eval = evaluate(Map.of("dryRun", true, "forceSeed", forceSeed), tenantId, actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> actionable =
                (List<Map<String, Object>>) eval.getOrDefault("actionableStatements", List.of());

        List<Map<String, Object>> mappings = new ArrayList<>();
        for (Map<String, Object> s : actionable) {
            Map<String, Object> m = new LinkedHashMap<>(s);
            m.put("obligationCode", "CRA-Art20-sbom");
            m.put("euArticleTags", List.of("CRA-Art20"));
            mappings.add(m);
        }

        List<Map<String, Object>> updated = List.of();
        CraNis2EvidenceService cra = craEvidenceProvider.getIfAvailable();
        if (cra != null && !dryRun && !mappings.isEmpty()) {
            updated = cra.applyArt20EvidenceFromSca(mappings, "OpenVEX", 341, tenantId, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("actionableStatements", actionable.size());
        out.put("mappedObligations", mappings.isEmpty() ? 0 : Math.max(1, updated.isEmpty() ? 1 : updated.size()));
        out.put("mappings", mappings);
        out.put("updatedObligations", updated);
        out.put("evaluate", eval);
        out.put("euArticleTags", List.of("CRA-Art20"));
        out.put("wave", 341);
        out.put("cue", "OpenVEX statements → CRA Art.20 SBOM/VEX obligation cues — not notified-body");
        return out;
    }

    private void ensureCatalog(UUID tenantId, String actor, boolean forceSeed) {
        Map<String, Object> sum = catalogSync.summary(tenantId);
        if (intVal(sum.get("documents")) == 0 || intVal(sum.get("statements")) == 0 || forceSeed) {
            catalogSync.syncDocuments(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncStatements(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
