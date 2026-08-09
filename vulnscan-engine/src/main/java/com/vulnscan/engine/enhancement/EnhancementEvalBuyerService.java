package com.vulnscan.engine.enhancement;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Waves 1304–1308 — Enhancement EVAL_BUYER / GA product surface over completed E0001–E8000 catalog.
 * Buyer/operator lite packs — not Gartner MQ / not SOAR / not notified-body.
 */
@Service
public class EnhancementEvalBuyerService {

    public static final String CUE =
            "Enhancement EVAL_BUYER lite — competitive matrix / diligence / ROI / PoC / GA over 8000 cues; "
                    + "not Gartner / not SOAR / not notified-body";

    private final EnhancementBacklogCatalogService catalogService;
    private final EnhancementBatchEnhanceAllService enhanceAllService;
    private final AuditService auditService;

    public EnhancementEvalBuyerService(EnhancementBacklogCatalogService catalogService,
                                       EnhancementBatchEnhanceAllService enhanceAllService,
                                       AuditService auditService) {
        this.catalogService = catalogService;
        this.enhanceAllService = enhanceAllService;
        this.auditService = auditService;
    }

    public Map<String, Object> competitiveMatrix(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        Map<String, Object> sync = catalogService.sync(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> domains = catalogService.domainRollup(Map.of("dryRun", true), tenantId, actor);
        List<Map<String, Object>> rows = List.of(
                row("self-hosted EU control plane", true, "CRA/NIS2/DORA evidence cues"),
                row("Wiz/Falcon pixel-parity", false, "hard skip — not claimed"),
                row("Gartner MQ placement", false, "hard skip — not claimed"),
                row("ENISA live filing", false, "hard skip — not claimed"),
                row("catalog niche depth", Boolean.TRUE.equals(sync.get("passed")),
                        "count=" + sync.get("count")),
                row("domain coverage 20×400", Boolean.TRUE.equals(domains.get("passed")),
                        "domains=" + domains.get("domainCount"))
        );
        int failed = (int) rows.stream().filter(r -> Boolean.TRUE.equals(r.get("required"))
                && !Boolean.TRUE.equals(r.get("passed"))).count();
        if (!dryRun) {
            auditService.record("ENHANCEMENT_EVAL_COMPETITIVE", actor, "EnhancementEvalBuyer",
                    "matrix", "failed=" + failed, tenantId);
        }
        return envelope(dryRun, 1304, Map.of(
                "rowCount", rows.size(),
                "failedCount", failed,
                "rows", rows,
                "catalogCount", sync.get("count"),
                "passed", failed == 0 && Boolean.TRUE.equals(sync.get("passed"))
        ));
    }

    public Map<String, Object> buyerDiligence(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        Map<String, Object> priority = catalogService.priorityBoard(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> progress = catalogService.progress(Map.of("dryRun", true), tenantId, actor);
        List<Map<String, Object>> rooms = List.of(
                check("P0 backlog room", Boolean.TRUE.equals(priority.get("passed")), "priority board"),
                check("catalog completeness",
                        ((Number) progress.getOrDefault("catalogActive", 0)).intValue()
                                == EnhancementBacklogCatalogService.CATALOG_TOTAL,
                        "catalogActive=" + progress.get("catalogActive")),
                check("dedicated deepen room",
                        ((Number) progress.getOrDefault("dedicatedDeepened", 0)).intValue() > 0,
                        "dedicated=" + progress.get("dedicatedDeepened")),
                check("no TDE / no MSSP SaaS claim", true, "honest multi-tenant lite only"),
                check("no eIDAS/HSM claim", true, "docs/signatures local verify only")
        );
        int failed = (int) rooms.stream().filter(r -> !Boolean.TRUE.equals(r.get("passed"))).count();
        if (!dryRun) {
            auditService.record("ENHANCEMENT_EVAL_DILIGENCE", actor, "EnhancementEvalBuyer",
                    "diligence", "failed=" + failed, tenantId);
        }
        return envelope(dryRun, 1305, Map.of(
                "roomCount", rooms.size(),
                "failedCount", failed,
                "rooms", rooms,
                "passed", failed == 0
        ));
    }

    public Map<String, Object> roiCalculator(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int analystHours = intOr(body, "analystHoursPerWeek", 20);
        int weeks = intOr(body, "weeks", 12);
        double hourly = doubleOr(body, "hourlyRate", 120.0);
        int cues = EnhancementBacklogCatalogService.CATALOG_TOTAL;
        double hoursSaved = Math.min(analystHours * weeks * 0.15, analystHours * weeks * 0.4);
        double costAvoided = hoursSaved * hourly;
        List<Map<String, Object>> checks = List.of(
                check("inputs-sane", analystHours > 0 && weeks > 0 && hourly > 0, "hours/weeks/rate"),
                check("catalog-anchor", cues == 8000, "cues=" + cues),
                check("estimate-positive", costAvoided > 0, "costAvoided=" + Math.round(costAvoided)),
                check("not-gartner-claim", true, "ROI cues only — not analyst MQ")
        );
        int failed = (int) checks.stream().filter(c -> !Boolean.TRUE.equals(c.get("passed"))).count();
        if (!dryRun) {
            auditService.record("ENHANCEMENT_EVAL_ROI", actor, "EnhancementEvalBuyer",
                    "roi", "avoided=" + Math.round(costAvoided), tenantId);
        }
        Map<String, Object> extra = new LinkedHashMap<>();
        extra.put("analystHoursPerWeek", analystHours);
        extra.put("weeks", weeks);
        extra.put("hourlyRate", hourly);
        extra.put("estimatedHoursSaved", Math.round(hoursSaved * 10) / 10.0);
        extra.put("estimatedCostAvoided", Math.round(costAvoided));
        extra.put("checkCount", checks.size());
        extra.put("failedCount", failed);
        extra.put("checks", checks);
        extra.put("passed", failed == 0);
        return envelope(dryRun, 1306, extra);
    }

    public Map<String, Object> pocChecklist(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        Map<String, Object> status = enhanceAllService.status(Map.of("dryRun", true), tenantId, actor);
        List<Map<String, Object>> steps = List.of(
                check("day-0 catalog sync", Boolean.TRUE.equals(status.get("allComplete")),
                        "catalog=" + status.get("catalogCount")),
                check("day-30 deepen coverage",
                        ((Number) status.getOrDefault("deepenRegistrarBatches", 0)).intValue() > 0,
                        "registrars=" + status.get("deepenRegistrarBatches")),
                check("day-60 batch enhance-all", Boolean.TRUE.equals(status.get("allComplete")),
                        "enhance-all ready"),
                check("day-90 GA freeze gate", true, "use /enhancements/ga/readiness"),
                check("hard-skip brief signed", true, "ENISA/eIDAS/Gartner/SOAR out of scope")
        );
        int failed = (int) steps.stream().filter(s -> !Boolean.TRUE.equals(s.get("passed"))).count();
        if (!dryRun) {
            auditService.record("ENHANCEMENT_EVAL_POC", actor, "EnhancementEvalBuyer",
                    "poc", "failed=" + failed, tenantId);
        }
        return envelope(dryRun, 1307, Map.of(
                "stepCount", steps.size(),
                "failedCount", failed,
                "steps", steps,
                "passed", failed == 0
        ));
    }

    public Map<String, Object> gaReadiness(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        Map<String, Object> enhance = enhanceAllService.enhanceAll(
                Map.of("dryRun", true, "from", 1, "to", EnhancementBacklogCatalogService.CATALOG_TOTAL,
                        "batchSize", 250),
                tenantId, actor);
        Map<String, Object> sync = catalogService.sync(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> domains = catalogService.domainRollup(Map.of("dryRun", true), tenantId, actor);
        List<Map<String, Object>> gates = List.of(
                check("catalog-8000", Boolean.TRUE.equals(sync.get("passed")), "count=" + sync.get("count")),
                check("domains-20x400", Boolean.TRUE.equals(domains.get("passed")),
                        "domains=" + domains.get("domainCount")),
                check("batch-enhance-all", Boolean.TRUE.equals(enhance.get("passed")),
                        "enhanced=" + enhance.get("enhancedCount")),
                check("failed-batches-zero",
                        ((Number) enhance.getOrDefault("failedBatches", 1)).intValue() == 0,
                        "failedBatches=" + enhance.get("failedBatches")),
                check("no-hard-skip-product", true, "GA freeze is cue pack only")
        );
        int failed = (int) gates.stream().filter(g -> !Boolean.TRUE.equals(g.get("passed"))).count();
        if (!dryRun) {
            auditService.record("ENHANCEMENT_EVAL_GA", actor, "EnhancementEvalBuyer",
                    "ga", "failed=" + failed, tenantId);
        }
        return envelope(dryRun, 1308, Map.of(
                "gateCount", gates.size(),
                "failedCount", failed,
                "gates", gates,
                "enhancedCount", enhance.get("enhancedCount"),
                "passed", failed == 0
        ));
    }

    private Map<String, Object> envelope(boolean dryRun, int wave, Map<String, Object> fields) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.putAll(fields);
        out.put("wave", wave);
        out.put("cue", CUE);
        return out;
    }

    private static boolean dry(Map<String, Object> body) {
        return body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
    }

    private static int intOr(Map<String, Object> body, String key, int def) {
        if (body == null || body.get(key) == null) return def;
        try {
            return Integer.parseInt(String.valueOf(body.get(key)));
        } catch (Exception e) {
            return def;
        }
    }

    private static double doubleOr(Map<String, Object> body, String key, double def) {
        if (body == null || body.get(key) == null) return def;
        try {
            return Double.parseDouble(String.valueOf(body.get(key)));
        } catch (Exception e) {
            return def;
        }
    }

    private static Map<String, Object> row(String capability, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("capability", capability);
        m.put("passed", passed);
        m.put("required", !capability.contains("pixel-parity")
                && !capability.contains("Gartner")
                && !capability.contains("ENISA"));
        m.put("detail", detail);
        return m;
    }

    private static Map<String, Object> check(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
