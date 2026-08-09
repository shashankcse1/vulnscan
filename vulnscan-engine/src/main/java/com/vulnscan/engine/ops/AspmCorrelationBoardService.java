package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 482 — ASPM correlation / multi-feed deepen lite.
 * Cross-scanner correlation cues — not DefectDojo engagement SaaS.
 */
@Service
public class AspmCorrelationBoardService {

    public static final String CUE =
            "ASPM correlation board lite — multi-feed/fingerprint join cues; not DefectDojo SaaS";

    private final AuditService auditService;

    public AspmCorrelationBoardService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> feeds = new ArrayList<>();
        feeds.add(feed("sca", true, "Trivy/Grype component join cue"));
        feeds.add(feed("sast", true, "Semgrep/SARIF path join cue"));
        feeds.add(feed("cspm", true, "Prowler/Kubescape asset join cue"));
        feeds.add(feed("runtime", true, "Falco/Wazuh ingest join cue"));
        feeds.add(feed("branch-scope", true, "product/branch scoped findings cue"));

        int failed = 0;
        for (Map<String, Object> f : feeds) {
            if (!Boolean.TRUE.equals(f.get("correlated"))) failed++;
        }

        if (!dryRun) {
            auditService.record("ASPM_CORRELATION_BOARD", actor, "AspmCorrelation", "board",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("feedCount", feeds.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("feeds", feeds);
        out.put("wave", 482);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> feed(String id, boolean correlated, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("correlated", correlated);
        m.put("detail", detail);
        return m;
    }
}
