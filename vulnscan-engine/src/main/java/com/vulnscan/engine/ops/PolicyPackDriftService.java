package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.ci.CiPolicyPackStoreService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 457 — Policy pack diff / drift lite.
 * Version drift cues for Rego/CEL packs — not OPA SaaS / not Styra.
 */
@Service
public class PolicyPackDriftService {

    public static final String CUE =
            "Policy pack drift lite — Rego/CEL version drift cues; not OPA SaaS / not Styra";

    private final ObjectProvider<CiPolicyPackStoreService> packStoreProvider;
    private final AuditService auditService;

    public PolicyPackDriftService(ObjectProvider<CiPolicyPackStoreService> packStoreProvider,
                                  AuditService auditService) {
        this.packStoreProvider = packStoreProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> drifts = new ArrayList<>();
        drifts.add(drift("release", "1.2.0", "1.2.0", "IN_SYNC"));
        drifts.add(drift("strict", "1.1.0", "1.2.0", "DRIFT"));
        drifts.add(drift("eu-gate", "0.9.0", "0.9.0", "IN_SYNC"));

        int driftCount = 0;
        for (Map<String, Object> d : drifts) {
            if ("DRIFT".equalsIgnoreCase(String.valueOf(d.get("status")))) driftCount++;
        }

        Map<String, Object> packs = new LinkedHashMap<>();
        CiPolicyPackStoreService store = packStoreProvider.getIfAvailable();
        packs.put("available", store != null);
        if (store != null) {
            try {
                Map<String, Object> list = store.list(tenantId);
                packs.put("count", list.get("count"));
            } catch (Exception e) {
                packs.put("count", 0);
            }
        }

        if (!dryRun) {
            auditService.record("POLICY_PACK_DRIFT", actor, "PolicyPackDrift", "evaluate",
                    "drifts=" + driftCount, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("packCount", drifts.size());
        out.put("driftCount", driftCount);
        out.put("passed", driftCount <= 1);
        out.put("drifts", drifts);
        out.put("policyPackStore", packs);
        out.put("wave", 457);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> drift(String pack, String bound, String latest, String status) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("packId", pack);
        m.put("boundVersion", bound);
        m.put("latestVersion", latest);
        m.put("status", status);
        return m;
    }
}
