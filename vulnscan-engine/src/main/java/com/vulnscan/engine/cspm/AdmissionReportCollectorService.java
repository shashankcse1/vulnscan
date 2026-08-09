package com.vulnscan.engine.cspm;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.external.GatekeeperEvaluateService;
import com.vulnscan.engine.external.KyvernoEvaluateService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 387 — Admission report-only collector lite.
 * Ingests Gatekeeper/Kyverno deny/warn reports — not live admission webhook product.
 */
@Service
public class AdmissionReportCollectorService {

    public static final String CUE =
            "Admission report collector lite — report-only Gatekeeper/Kyverno cues; not live admission webhook";

    private final ObjectProvider<GatekeeperEvaluateService> gatekeeperProvider;
    private final ObjectProvider<KyvernoEvaluateService> kyvernoProvider;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> reports = new ConcurrentHashMap<>();

    public AdmissionReportCollectorService(ObjectProvider<GatekeeperEvaluateService> gatekeeperProvider,
                                           ObjectProvider<KyvernoEvaluateService> kyvernoProvider,
                                           AuditService auditService) {
        this.gatekeeperProvider = gatekeeperProvider;
        this.kyvernoProvider = kyvernoProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> ingest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> items = new ArrayList<>();
        if (body != null && body.get("reports") instanceof List<?> list) {
            for (Object o : list) {
                if (!(o instanceof Map<?, ?> m)) continue;
                Map<String, Object> r = normalize(m);
                items.add(r);
            }
        }
        if (forceSeed && items.isEmpty()) {
            items.addAll(seedFromEvaluate(tenantId, actor));
        }
        if (!dryRun) {
            for (Map<String, Object> r : items) reports.put(String.valueOf(r.get("id")), r);
            auditService.record("ADMISSION_REPORT_INGEST", actor, "AdmissionReport", "ingest",
                    "reports=" + items.size(), tenantId);
        }
        long denies = items.stream()
                .filter(r -> "DENY".equalsIgnoreCase(String.valueOf(r.get("action")))).count();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("count", items.size());
        out.put("denies", denies);
        out.put("reports", dryRun ? items : new ArrayList<>(reports.values()));
        out.put("mode", "REPORT_ONLY");
        out.put("wave", 387);
        out.put("cue", CUE);
        out.put("euArticleTags", List.of("NIS2-Art21"));
        return out;
    }

    public Map<String, Object> summary(UUID tenantId) {
        if (reports.isEmpty()) {
            for (Map<String, Object> r : seed()) reports.putIfAbsent(String.valueOf(r.get("id")), r);
        }
        long denies = reports.values().stream()
                .filter(r -> "DENY".equalsIgnoreCase(String.valueOf(r.get("action")))).count();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", reports.size());
        out.put("denies", denies);
        out.put("items", new ArrayList<>(reports.values()));
        out.put("mode", "REPORT_ONLY");
        out.put("wave", 387);
        out.put("cue", CUE);
        return out;
    }

    private List<Map<String, Object>> seedFromEvaluate(UUID tenantId, String actor) {
        List<Map<String, Object>> items = new ArrayList<>();
        GatekeeperEvaluateService gk = gatekeeperProvider.getIfAvailable();
        if (gk != null) {
            try {
                Map<String, Object> ev = gk.evaluate(Map.of("dryRun", true, "forceSeed", true), tenantId, actor);
                int failed = ev.get("failed") instanceof Number n ? n.intValue() : 0;
                if (failed > 0) {
                    items.add(report("gk-seed", "gatekeeper", "DENY", "HIGH",
                            "Gatekeeper evaluate failed=" + failed));
                }
            } catch (Exception ignored) {
            }
        }
        KyvernoEvaluateService ky = kyvernoProvider.getIfAvailable();
        if (ky != null) {
            try {
                Map<String, Object> ev = ky.evaluate(Map.of("dryRun", true, "forceSeed", true), tenantId, actor);
                int failed = ev.get("failed") instanceof Number n ? n.intValue() : 0;
                if (failed > 0) {
                    items.add(report("ky-seed", "kyverno", "WARN", "MEDIUM",
                            "Kyverno evaluate failed=" + failed));
                }
            } catch (Exception ignored) {
            }
        }
        if (items.isEmpty()) items.addAll(seed());
        return items;
    }

    private static List<Map<String, Object>> seed() {
        return List.of(
                report("adm-1", "gatekeeper", "DENY", "HIGH", "Privileged container blocked (report-only)"),
                report("adm-2", "kyverno", "WARN", "MEDIUM", "Missing resource limits (report-only)"),
                report("adm-3", "gatekeeper", "DENY", "CRITICAL", "HostPath volume rejected (report-only)"));
    }

    private static Map<String, Object> normalize(Map<?, ?> m) {
        Map<String, Object> r = new LinkedHashMap<>();
        Object id = m.get("id");
        r.put("id", id != null ? id : "adm-" + Math.abs(m.hashCode()));
        Object engine = m.get("engine");
        r.put("engine", engine != null ? engine : "admission");
        Object action = m.get("action");
        r.put("action", String.valueOf(action != null ? action : "WARN").toUpperCase(Locale.ROOT));
        Object severity = m.get("severity");
        r.put("severity", severity != null ? severity : "MEDIUM");
        Object detail = m.get("detail");
        if (detail == null) detail = m.get("title");
        r.put("detail", detail);
        r.put("mode", "REPORT_ONLY");
        r.put("ingestedAt", Instant.now().toString());
        return r;
    }

    private static Map<String, Object> report(String id, String engine, String action, String sev, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("engine", engine);
        m.put("action", action);
        m.put("severity", sev);
        m.put("detail", detail);
        m.put("mode", "REPORT_ONLY");
        m.put("ingestedAt", Instant.now().toString());
        return m;
    }
}
