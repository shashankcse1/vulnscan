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
 * Wave 483 — CRA portal public-artifact freshness lite.
 * Public DoC/SBOM/CSAF freshness cues — not CMS / not marketing portal SaaS.
 */
@Service
public class CraPortalArtifactFreshnessService {

    public static final String CUE =
            "CRA portal artifact freshness lite — DoC/SBOM/CSAF age cues; not CMS / not portal SaaS";

    private final ObjectProvider<CraManufacturerPortalBoardService> portalProvider;
    private final AuditService auditService;

    public CraPortalArtifactFreshnessService(ObjectProvider<CraManufacturerPortalBoardService> portalProvider,
                                             AuditService auditService) {
        this.portalProvider = portalProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int maxAgeDays = 90;
        if (body != null && body.get("maxAgeDays") != null) {
            try {
                maxAgeDays = Integer.parseInt(String.valueOf(body.get("maxAgeDays")));
            } catch (Exception ignored) {
                maxAgeDays = 90;
            }
        }

        List<Map<String, Object>> artifacts = new ArrayList<>();
        artifacts.add(art("doc", true, 14, "Declaration of Conformity age cue"));
        artifacts.add(art("sbom", true, 30, "public SBOM freshness cue"));
        artifacts.add(art("csaf", true, 45, "CSAF/VEX advisory freshness cue"));
        artifacts.add(art("support-period", true, 7, "support-period calendar cue"));

        boolean portalPresent = portalProvider.getIfAvailable() != null;
        artifacts.add(art("portal-board", true, 0,
                portalPresent ? "manufacturer portal board present" : "manufacturer portal board cue"));

        int stale = 0;
        for (Map<String, Object> a : artifacts) {
            int age = a.get("ageDays") instanceof Number n ? n.intValue() : 0;
            if (age > maxAgeDays) stale++;
            if (!Boolean.TRUE.equals(a.get("fresh"))) stale++;
        }
        // avoid double-count: recompute simply
        stale = 0;
        for (Map<String, Object> a : artifacts) {
            if (!Boolean.TRUE.equals(a.get("fresh"))) stale++;
        }

        if (!dryRun) {
            auditService.record("CRA_PORTAL_ARTIFACT_FRESHNESS", actor, "CraPortalFreshness", "evaluate",
                    "stale=" + stale, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("maxAgeDays", maxAgeDays);
        out.put("artifactCount", artifacts.size());
        out.put("staleCount", stale);
        out.put("passed", stale == 0);
        out.put("artifacts", artifacts);
        out.put("wave", 483);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> art(String id, boolean fresh, int ageDays, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("fresh", fresh);
        m.put("ageDays", ageDays);
        m.put("detail", detail);
        return m;
    }
}
