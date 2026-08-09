package com.vulnscan.engine.enhancement;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 529 / Phase 14–16 expand — Enhancement backlog evidence board (ENH sensors for all 8000).
 */
@Service
public class EnhancementBacklogEvidenceBoardService {

    public static final String CUE =
            "Enhancement backlog board lite — ENH catalog sensors for 8000 items; not Gartner / not SOAR";

    private final EnhancementBacklogCatalogService catalogService;
    private final AuditService auditService;

    public EnhancementBacklogEvidenceBoardService(EnhancementBacklogCatalogService catalogService,
                                                  AuditService auditService) {
        this.catalogService = catalogService;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int from = 1;
        int to = EnhancementBacklogCatalogService.CATALOG_TOTAL;
        if (body != null && body.get("from") != null) {
            try { from = Integer.parseInt(String.valueOf(body.get("from"))); } catch (Exception ignored) {}
        }
        if (body != null && body.get("to") != null) {
            try { to = Integer.parseInt(String.valueOf(body.get("to"))); } catch (Exception ignored) {}
        }

        Map<String, Object> sync = catalogService.sync(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> range = catalogService.evaluateRange(
                Map.of("dryRun", true, "from", from, "to", to), tenantId, actor);
        Map<String, Object> domains = catalogService.domainRollup(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> pri = catalogService.priorityBoard(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> ci = catalogService.ciDimension(Map.of("dryRun", true), tenantId, actor);

        List<Map<String, Object>> sensors = new ArrayList<>();
        int totalFailed = 0;
        totalFailed += add(sensors, "catalog-sync", sync, "count=" + sync.get("count"));
        totalFailed += add(sensors, "range-" + from + "-" + to, range, "count=" + range.get("count"));
        totalFailed += add(sensors, "domain-rollup", domains, "domains=" + domains.get("domainCount"));
        totalFailed += add(sensors, "priority-board", pri, "rows=" + pri.get("rowCount"));
        totalFailed += add(sensors, "ci-dimension", ci, "passed=" + ci.get("passed"));

        if (!dryRun) {
            auditService.record("ENHANCEMENT_BACKLOG_BOARD", actor, "EnhancementBoard", "board",
                    "sensors=" + sensors.size() + " failed=" + totalFailed, tenantId);
        }

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("catalogCount", sync.get("count"));
        summary.put("rangeCount", range.get("count"));
        summary.put("domainsOk", domains.get("passed"));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("from", from);
        out.put("to", to);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", totalFailed);
        out.put("sensors", sensors);
        out.put("summary", summary);
        out.put("wave", 529);
        out.put("cue", CUE);
        return out;
    }

    private static int add(List<Map<String, Object>> sensors, String id, Map<String, Object> src, String detail) {
        int fail = Boolean.TRUE.equals(src.get("passed")) ? 0 : 1;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("wave", src.get("wave"));
        m.put("failed", fail);
        m.put("detail", detail);
        sensors.add(m);
        return fail;
    }
}
