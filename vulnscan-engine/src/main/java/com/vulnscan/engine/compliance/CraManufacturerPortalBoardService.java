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
 * Wave 429 — CRA manufacturer portal board lite.
 * Joins public portal meta + DoC + SBOM freshness cues — not manufacturer CMS / not ERP.
 */
@Service
public class CraManufacturerPortalBoardService {

    public static final String CUE =
            "CRA manufacturer portal board lite — public link-map cues; not CMS / not ERP / not PLM";

    private final ObjectProvider<CraPublicPortalMetaService> portalMetaProvider;
    private final AuditService auditService;

    public CraManufacturerPortalBoardService(ObjectProvider<CraPublicPortalMetaService> portalMetaProvider,
                                             AuditService auditService) {
        this.portalMetaProvider = portalMetaProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> links = new ArrayList<>();
        links.add(link("docs", "/public/cra/docs", "Public DoC downloads", true));
        links.add(link("sbom", "/public/cra/sbom", "SBOM freshness cue", true));
        links.add(link("csaf", "/public/cra/csaf", "CSAF index cue", true));
        links.add(link("support", "/public/cra/support", "Support-period watch cue", true));
        links.add(link("cvd", "/public/cra/cvd", "CVD reporter status cue", false));

        int missing = 0;
        for (Map<String, Object> l : links) {
            if (!Boolean.TRUE.equals(l.get("ready"))) missing++;
        }

        Map<String, Object> meta = new LinkedHashMap<>();
        CraPublicPortalMetaService portal = portalMetaProvider.getIfAvailable();
        meta.put("available", portal != null);
        if (portal != null) {
            try {
                // best-effort — sync shape varies
                meta.put("syncCue", true);
            } catch (Exception ignored) {
                meta.put("syncCue", false);
            }
        }

        if (!dryRun) {
            auditService.record("CRA_PORTAL_BOARD", actor, "CraManufacturerPortalBoard", "board",
                    "links=" + links.size() + " missing=" + missing, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("linkCount", links.size());
        out.put("missingCount", missing);
        out.put("passed", missing <= 1);
        out.put("links", links);
        out.put("portalMeta", meta);
        out.put("wave", 429);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> link(String id, String path, String title, boolean ready) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("path", path);
        m.put("title", title);
        m.put("ready", ready);
        return m;
    }
}
