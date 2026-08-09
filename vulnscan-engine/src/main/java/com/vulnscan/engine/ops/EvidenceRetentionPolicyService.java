package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.retention.DataRetentionService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 463 — Evidence retention policy lite.
 * Retention/purge plan cues — not full DLP / not legal-hold SaaS.
 */
@Service
public class EvidenceRetentionPolicyService {

    public static final String CUE =
            "Evidence retention policy lite — retention/purge plan cues; not DLP / not legal-hold SaaS";

    private final ObjectProvider<DataRetentionService> retentionProvider;
    private final AuditService auditService;

    public EvidenceRetentionPolicyService(ObjectProvider<DataRetentionService> retentionProvider,
                                          AuditService auditService) {
        this.retentionProvider = retentionProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> policies = new ArrayList<>();
        policies.add(policy("findings", 365, "KEEP", "open findings exempt"));
        policies.add(policy("scan-artifacts", 90, "PURGE_CUE", "SARIF/logs"));
        policies.add(policy("audit-events", 730, "KEEP", "compliance retention"));
        policies.add(policy("capsules", 1825, "KEEP", "evidence capsules"));
        policies.add(policy("webhooks-outbox", 30, "PURGE_CUE", "poison-queue TTL"));

        Map<String, Object> join = new LinkedHashMap<>();
        join.put("dataRetentionAvailable", retentionProvider.getIfAvailable() != null);

        if (!dryRun) {
            auditService.record("EVIDENCE_RETENTION_POLICY", actor, "EvidenceRetentionPolicy", "evaluate",
                    "policies=" + policies.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("policyCount", policies.size());
        out.put("passed", true);
        out.put("policies", policies);
        out.put("retentionJoin", join);
        out.put("wave", 463);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> policy(String id, int days, String action, String note) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("retainDays", days);
        m.put("action", action);
        m.put("note", note);
        return m;
    }
}
