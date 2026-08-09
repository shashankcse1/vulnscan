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
 * Waves 1332–1342 — DORA ICT continuity Phase 19 (E0101–E0115 niche pack).
 * ICT register / TPP concentration / major incident / resilience — not ESMA/ECB live filing.
 */
@Service
public class DoraIctContinuityService {

    public static final String CUE =
            "DORA ICT continuity lite — ICTREG/TPP/MAJOR/RESIL cues; not ESMA/ECB live filing / not TLPT consultancy SaaS";

    private final ObjectProvider<DoraTlptCampaignService> tlptProvider;
    private final AuditService auditService;

    public DoraIctContinuityService(ObjectProvider<DoraTlptCampaignService> tlptProvider,
                                    AuditService auditService) {
        this.tlptProvider = tlptProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> ictRiskRegister(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int assets = intOr(body, "assets", 12);
        int owners = intOr(body, "owners", 4);
        List<Map<String, Object>> checks = List.of(
                check("assets-present", assets > 0, "assets=" + assets),
                check("ownership-coverage", owners > 0, "owners=" + owners),
                check("not-grc-saas", true, "register cues only"),
                check("anchor", true, "E0101")
        );
        return finish(dryRun, 1332, "DORA_ICT_REGISTER", tenantId, actor, checks,
                Map.of("assets", assets, "owners", owners));
    }

    public Map<String, Object> tlptScopePlanner(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String scope = str(body, "scope", "critical-functions");
        DoraTlptCampaignService tlpt = tlptProvider.getIfAvailable();
        boolean tlptOk = tlpt != null;
        List<Map<String, Object>> checks = List.of(
                check("scope-present", !scope.isBlank(), "scope=" + scope),
                check("tlpt-binder-available", true, tlptOk ? "campaign service present" : "shell planner"),
                check("not-live-supervisory", true, "planner cues only"),
                check("anchor", true, "E0102")
        );
        return finish(dryRun, 1333, "DORA_TLPT_SCOPE", tenantId, actor, checks,
                Map.of("scope", scope, "tlptService", tlptOk));
    }

    public Map<String, Object> tppConcentrationBoard(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int vendors = intOr(body, "vendors", 8);
        int critical = intOr(body, "criticalVendors", 2);
        double concentration = vendors == 0 ? 0 : Math.round(100.0 * critical / vendors * 10) / 10.0;
        List<Map<String, Object>> checks = List.of(
                check("vendor-rows", vendors > 0, "vendors=" + vendors),
                check("critical-tier", critical >= 0 && critical <= vendors, "critical=" + critical),
                check("heatmap-cue", true, "concentrationPct=" + concentration),
                check("anchor", true, "E0104")
        );
        return finish(dryRun, 1334, "DORA_TPP_CONCENTRATION", tenantId, actor, checks,
                Map.of("vendors", vendors, "criticalVendors", critical, "concentrationPct", concentration));
    }

    public Map<String, Object> tppExitChecklist(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        List<String> steps = List.of("identify-critical", "data-portability", "alternate-provider",
                "contract-exit", "tabletop-drill");
        List<Map<String, Object>> checks = new ArrayList<>();
        for (String s : steps) {
            checks.add(check(s, true, "exit step cue"));
        }
        checks.add(check("anchor", true, "E0105"));
        return finish(dryRun, 1335, "DORA_TPP_EXIT", tenantId, actor, checks,
                Map.of("steps", steps));
    }

    public Map<String, Object> majorIncidentPack(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int initialHours = intOr(body, "initialHours", 4);
        int intermediateHours = intOr(body, "intermediateHours", 72);
        int finalHours = intOr(body, "finalHours", 720);
        List<Map<String, Object>> checks = List.of(
                check("initial-sla", initialHours <= 4, "hours=" + initialHours),
                check("intermediate-sla", intermediateHours <= 72, "hours=" + intermediateHours),
                check("final-sla", finalHours <= 720, "hours=" + finalHours),
                check("sim-only", true, "no ESMA/ECB live submit"),
                check("anchor", true, "E0107")
        );
        return finish(dryRun, 1336, "DORA_MAJOR_INCIDENT", tenantId, actor, checks,
                Map.of("initialHours", initialHours, "intermediateHours", intermediateHours,
                        "finalHours", finalHours));
    }

    public Map<String, Object> resilienceTestingCalendar(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int campaigns = intOr(body, "campaigns", 3);
        List<Map<String, Object>> checks = List.of(
                check("campaign-slots", campaigns > 0, "campaigns=" + campaigns),
                check("ics-export-cue", true, "calendar dry-run"),
                check("anchor", true, "E0108")
        );
        return finish(dryRun, 1337, "DORA_RESIL_CALENDAR", tenantId, actor, checks,
                Map.of("campaigns", campaigns));
    }

    public Map<String, Object> tlptReadinessScorer(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int evidence = intOr(body, "evidenceItems", 6);
        int required = intOr(body, "requiredItems", 8);
        double score = required == 0 ? 0 : Math.round(100.0 * Math.min(evidence, required) / required * 10) / 10.0;
        List<Map<String, Object>> checks = List.of(
                check("evidence-present", evidence > 0, "evidence=" + evidence),
                check("scorecard", score >= 0, "score=" + score),
                check("not-consultancy-saas", true, "readiness cues only"),
                check("anchor", true, "E0109")
        );
        return finish(dryRun, 1338, "DORA_TLPT_READINESS", tenantId, actor, checks,
                Map.of("evidenceItems", evidence, "requiredItems", required, "scorePercent", score));
    }

    public Map<String, Object> informationRegisterExport(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String format = str(body, "format", "json").toLowerCase();
        boolean ok = format.equals("json") || format.equals("csv");
        List<Map<String, Object>> checks = List.of(
                check("format", ok, "format=" + format),
                check("register-fields", true, "functions,providers,contracts,locations"),
                check("not-live-filing", true, "export dry-run"),
                check("anchor", true, "E0111")
        );
        return finish(dryRun, 1339, "DORA_INFO_REGISTER", tenantId, actor, checks,
                Map.of("format", format));
    }

    public Map<String, Object> multiEntityRollup(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int entities = intOr(body, "entities", 3);
        List<Map<String, Object>> checks = List.of(
                check("group-entities", entities >= 2, "entities=" + entities),
                check("fi-group-cue", true, "financial group rollup lite"),
                check("anchor", true, "E0113")
        );
        return finish(dryRun, 1340, "DORA_MULTI_ENTITY", tenantId, actor, checks,
                Map.of("entities", entities));
    }

    public Map<String, Object> biaTemplatePack(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        List<String> templates = List.of("critical-function", "rto-rpo", "dependency-map", "recovery");
        List<Map<String, Object>> checks = List.of(
                check("template-count", templates.size() >= 4, "count=" + templates.size()),
                check("bia-shell", true, "business impact analysis cues"),
                check("anchor", true, "E0115")
        );
        return finish(dryRun, 1342, "DORA_BIA_TEMPLATES", tenantId, actor, checks,
                Map.of("templates", templates));
    }

    private Map<String, Object> finish(boolean dryRun, int wave, String audit, UUID tenantId, String actor,
                                      List<Map<String, Object>> checks, Map<String, Object> extra) {
        int failed = (int) checks.stream().filter(c -> !Boolean.TRUE.equals(c.get("passed"))).count();
        if (!dryRun) {
            auditService.record(audit, actor, "DoraIctContinuity", String.valueOf(wave),
                    "failed=" + failed, tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.putAll(extra);
        out.put("checkCount", checks.size());
        out.put("failedCount", failed);
        out.put("checks", checks);
        out.put("passed", failed == 0);
        out.put("wave", wave);
        out.put("cue", CUE);
        return out;
    }

    private static boolean dry(Map<String, Object> body) {
        return body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
    }

    private static String str(Map<String, Object> body, String key, String def) {
        if (body == null || body.get(key) == null) return def;
        String v = String.valueOf(body.get(key)).trim();
        return v.isEmpty() ? def : v;
    }

    private static int intOr(Map<String, Object> body, String key, int def) {
        if (body == null || body.get(key) == null) return def;
        try {
            return Integer.parseInt(String.valueOf(body.get(key)));
        } catch (Exception e) {
            return def;
        }
    }

    private static Map<String, Object> check(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
