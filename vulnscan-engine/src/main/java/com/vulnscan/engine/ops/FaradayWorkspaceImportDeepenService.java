package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 443 — Faraday workspace import deepen lite.
 * Deepens import-mapped cues — not Faraday agent dispatcher / not full bi-sync SaaS.
 */
@Service
public class FaradayWorkspaceImportDeepenService {

    public static final String CUE =
            "Faraday workspace import deepen lite — import-mapped cues; not agent dispatcher / not bi-sync SaaS";

    private final AuditService auditService;

    public FaradayWorkspaceImportDeepenService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> deepen(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> workspaces = new ArrayList<>();
        if (forceSeed) {
            workspaces.add(ws("ws-lab-1", "Lab pentest workspace", 12, "MAPPED"));
            workspaces.add(ws("ws-lab-2", "Red-team cue", 4, "PENDING"));
        }

        List<Map<String, Object>> actions = new ArrayList<>();
        actions.add(Map.of("step", 1, "action", "list-workspaces", "ref", "/api/v1/integrations/faraday/workspaces"));
        actions.add(Map.of("step", 2, "action", "import-mapped", "ref", "/api/v1/integrations/faraday/import-mapped"));
        actions.add(Map.of("step", 3, "action", "bind-findings", "ref", "finding link cues"));

        int pending = 0;
        for (Map<String, Object> w : workspaces) {
            if (!"MAPPED".equalsIgnoreCase(String.valueOf(w.get("status")))) pending++;
        }

        if (!dryRun) {
            auditService.record("FARADAY_IMPORT_DEEPEN", actor, "FaradayImportDeepen", "deepen",
                    "workspaces=" + workspaces.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("workspaceCount", workspaces.size());
        out.put("pendingCount", pending);
        out.put("passed", pending <= 1);
        out.put("workspaces", workspaces);
        out.put("actions", actions);
        out.put("wave", 443);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> ws(String id, String name, int vulns, String status) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("name", name);
        m.put("vulnCountCue", vulns);
        m.put("status", status);
        return m;
    }
}
