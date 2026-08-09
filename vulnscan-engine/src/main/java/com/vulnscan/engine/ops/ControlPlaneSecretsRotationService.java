package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 466 — Control-plane secrets rotation checklist lite.
 * API key / DB / forge token rotation cues — not vault SaaS / not HSM.
 */
@Service
public class ControlPlaneSecretsRotationService {

    public static final String CUE =
            "Control-plane secrets rotation lite — API/DB/forge token cues; not vault SaaS / not HSM";

    private final AuditService auditService;

    public ControlPlaneSecretsRotationService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> checklist(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> items = new ArrayList<>();
        items.add(item("api-key", "DUE", 90, "rotate vulnscan.security.api-key"));
        items.add(item("db-password", "OK", 180, "rotate datasource password"));
        items.add(item("forge-tokens", "DUE", 60, "GitHub/GitLab PATs"));
        items.add(item("oidc-client-secret", "OK", 365, "IdP client secret"));
        items.add(item("signing-keys", "OK", 730, "capsule Ed25519 keys — not eIDAS"));

        int due = 0;
        for (Map<String, Object> i : items) {
            if ("DUE".equalsIgnoreCase(String.valueOf(i.get("status")))) due++;
        }

        if (!dryRun) {
            auditService.record("SECRETS_ROTATION_CHECKLIST", actor, "ControlPlaneSecretsRotation", "checklist",
                    "due=" + due, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("itemCount", items.size());
        out.put("dueCount", due);
        out.put("passed", due <= 2);
        out.put("items", items);
        out.put("wave", 466);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> item(String id, String status, int maxAgeDays, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("status", status);
        m.put("maxAgeDays", maxAgeDays);
        m.put("detail", detail);
        return m;
    }
}
