package com.vulnscan.engine.cspm;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Wave 380 — OpenSCAP baseline ingest lite.
 * XML/XCCDF cue parse + seeded CIS-ish results — not OpenSCAP SaaS / not SCAP workbench product.
 */
@Service
public class OpenScapIngestService {

    public static final String CUE =
            "OpenSCAP ingest lite — XCCDF/XML cue parse + seeded baselines; not OpenSCAP SaaS / not SCAP workbench";

    private static final Pattern RULE_ID = Pattern.compile("id\\s*=\\s*\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);
    private static final Pattern RESULT = Pattern.compile("<result>([^<]+)</result>", Pattern.CASE_INSENSITIVE);

    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> results = new ConcurrentHashMap<>();

    public OpenScapIngestService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> ingest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        String xml = body != null && body.get("xml") != null ? String.valueOf(body.get("xml")) : null;

        List<Map<String, Object>> parsed = new ArrayList<>();
        if (xml != null && !xml.isBlank()) {
            parsed.addAll(parseXmlCue(xml));
        }
        if (forceSeed && parsed.isEmpty()) {
            parsed.addAll(seed());
        }
        if (!dryRun) {
            for (Map<String, Object> r : parsed) results.put(String.valueOf(r.get("id")), r);
            auditService.record("OPENSCAP_INGEST", actor, "OpenScap", "ingest",
                    "results=" + parsed.size(), tenantId);
        }
        long fails = parsed.stream()
                .filter(r -> "fail".equalsIgnoreCase(String.valueOf(r.get("result"))))
                .count();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("count", parsed.size());
        out.put("failed", fails);
        out.put("results", dryRun ? parsed : new ArrayList<>(results.values()));
        out.put("wave", 380);
        out.put("cue", CUE);
        out.put("euArticleTags", List.of("NIS2-Art21"));
        return out;
    }

    public Map<String, Object> summary(UUID tenantId) {
        if (results.isEmpty()) {
            for (Map<String, Object> r : seed()) results.putIfAbsent(String.valueOf(r.get("id")), r);
        }
        long fails = results.values().stream()
                .filter(r -> "fail".equalsIgnoreCase(String.valueOf(r.get("result")))).count();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", results.size());
        out.put("failed", fails);
        out.put("items", new ArrayList<>(results.values()));
        out.put("wave", 380);
        out.put("cue", CUE);
        return out;
    }

    private static List<Map<String, Object>> parseXmlCue(String xml) {
        List<Map<String, Object>> out = new ArrayList<>();
        Matcher rm = RESULT.matcher(xml);
        Matcher idm = RULE_ID.matcher(xml);
        String result = rm.find() ? rm.group(1).trim().toLowerCase(Locale.ROOT) : "fail";
        String rule = idm.find() ? idm.group(1) : "xccdf-rule-unknown";
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", "xml-" + Math.abs(rule.hashCode()));
        m.put("ruleId", rule);
        m.put("result", result.contains("pass") ? "pass" : "fail");
        m.put("severity", "fail".equals(m.get("result")) ? "HIGH" : "INFO");
        m.put("title", "OpenSCAP rule " + rule);
        m.put("source", "XML");
        m.put("ingestedAt", Instant.now().toString());
        out.add(m);
        return out;
    }

    private static List<Map<String, Object>> seed() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(r("oscap-1", "xccdf_org.ssgproject.content_rule_sshd_disable_root_login", "fail", "HIGH"));
        list.add(r("oscap-2", "xccdf_org.ssgproject.content_rule_firewalld_enabled", "fail", "MEDIUM"));
        list.add(r("oscap-3", "xccdf_org.ssgproject.content_rule_sudo_require_authentication", "pass", "INFO"));
        list.add(r("oscap-4", "xccdf_org.ssgproject.content_rule_ensure_gpgcheck", "fail", "HIGH"));
        return list;
    }

    private static Map<String, Object> r(String id, String rule, String result, String sev) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("ruleId", rule);
        m.put("result", result);
        m.put("severity", sev);
        m.put("title", rule.substring(Math.max(0, rule.lastIndexOf('_') + 1)));
        m.put("source", "SEED");
        m.put("ingestedAt", Instant.now().toString());
        return m;
    }
}
