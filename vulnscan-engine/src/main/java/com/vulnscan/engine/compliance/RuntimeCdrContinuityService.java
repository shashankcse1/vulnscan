package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Waves 1416–1426 — Runtime/CDR continuity Phase 25 (E0401–E0412 niche pack).
 * Wazuh / Falco / osquery / ATT&CK / drift — not Falco daemon product / not SOAR.
 */
@Service
public class RuntimeCdrContinuityService {

    public static final String CUE =
            "Runtime/CDR continuity lite — WAZUH/OSQUERY/ATTCK/DRIFT cues; not Falco daemon product / not SOAR";

    private final AuditService auditService;

    public RuntimeCdrContinuityService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> wazuhArt21Bridge(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int alerts = intOr(body, "alerts", 3);
        List<Map<String, Object>> checks = List.of(
                check("alerts", alerts >= 0, "alerts=" + alerts),
                check("art21-bridge", true, "Wazuh evaluate → Art.21 cues"),
                check("not-daemon", true, "import/evaluate lite"),
                check("anchor", true, "E0401")
        );
        return finish(dryRun, 1416, "RUNTIME_WAZUH", tenantId, actor, checks, Map.of("alerts", alerts));
    }

    public Map<String, Object> falcoRuleCiGate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int rules = intOr(body, "rules", 5);
        List<Map<String, Object>> checks = List.of(
                check("rules", rules > 0, "rules=" + rules),
                check("ci-gate", true, "Falco rule pack CI gate cues"),
                check("not-daemon-product", true, "gate cues — not Falco daemon SaaS"),
                check("anchor", true, "E0402")
        );
        return finish(dryRun, 1417, "RUNTIME_FALCO_CI", tenantId, actor, checks, Map.of("rules", rules));
    }

    public Map<String, Object> osqueryJobQueue(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int jobs = intOr(body, "jobs", 2);
        List<Map<String, Object>> checks = List.of(
                check("jobs", jobs > 0, "jobs=" + jobs),
                check("scheduled-pack", true, "osquery job queue cues"),
                check("anchor", true, "E0403")
        );
        return finish(dryRun, 1418, "RUNTIME_OSQUERY", tenantId, actor, checks, Map.of("jobs", jobs));
    }

    public Map<String, Object> runtimeFindingJoin(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        double confidence = 0.75;
        if (body != null && body.get("confidence") != null) {
            try {
                confidence = Double.parseDouble(String.valueOf(body.get("confidence")));
            } catch (Exception ignored) {
                confidence = 0.75;
            }
        }
        List<Map<String, Object>> checks = List.of(
                check("confidence-range", confidence >= 0 && confidence <= 1, "confidence=" + confidence),
                check("join-ui", true, "runtime↔finding join cues"),
                check("anchor", true, "E0404")
        );
        return finish(dryRun, 1419, "RUNTIME_FINDING_JOIN", tenantId, actor, checks,
                Map.of("confidence", confidence));
    }

    public Map<String, Object> processImageCveKillChain(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int hops = intOr(body, "hops", 3);
        List<Map<String, Object>> checks = List.of(
                check("hops", hops > 0, "hops=" + hops),
                check("kill-chain", true, "process→image→CVE view cues"),
                check("anchor", true, "E0405")
        );
        return finish(dryRun, 1420, "RUNTIME_KILLCHAIN", tenantId, actor, checks, Map.of("hops", hops));
    }

    public Map<String, Object> ebpfSensorContract(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String adapter = str(body, "adapter", "tetragon").toLowerCase(Locale.ROOT);
        List<Map<String, Object>> checks = List.of(
                check("adapter-set", !adapter.isBlank(), "adapter=" + adapter),
                check("contract-only", true, "eBPF ingest contract — not daemon product"),
                check("anchor", true, "E0406")
        );
        return finish(dryRun, 1421, "RUNTIME_EBPF", tenantId, actor, checks, Map.of("adapter", adapter));
    }

    public Map<String, Object> containerDriftSbom(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int drift = intOr(body, "driftCount", 0);
        List<Map<String, Object>> checks = List.of(
                check("drift-count", drift >= 0, "drift=" + drift),
                check("running-vs-image", true, "container drift vs image SBOM cues"),
                check("anchor", true, "E0407")
        );
        return finish(dryRun, 1422, "RUNTIME_DRIFT", tenantId, actor, checks, Map.of("driftCount", drift));
    }

    public Map<String, Object> stixTaxiiExport(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        String format = str(body, "format", "stix2").toLowerCase(Locale.ROOT);
        List<Map<String, Object>> checks = List.of(
                check("format-stix", format.contains("stix"), "format=" + format),
                check("taxii-lite", true, "STIX/TAXII lite export cues"),
                check("anchor", true, "E0409")
        );
        return finish(dryRun, 1423, "RUNTIME_STIX", tenantId, actor, checks, Map.of("format", format));
    }

    public Map<String, Object> mitreAttackHeatmap(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        List<String> tactics = List.of("initial-access", "execution", "persistence", "lateral-movement");
        List<Map<String, Object>> checks = new ArrayList<>();
        for (String t : tactics) {
            checks.add(check("tactic-" + t, true, "heatmap cue"));
        }
        checks.add(check("anchor", true, "E0410"));
        return finish(dryRun, 1424, "RUNTIME_ATTCK", tenantId, actor, checks, Map.of("tactics", tactics));
    }

    public Map<String, Object> incidentTimelineBuilder(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        int sensors = intOr(body, "sensors", 3);
        List<Map<String, Object>> checks = List.of(
                check("sensors", sensors > 0, "sensors=" + sensors),
                check("timeline", true, "multi-sensor incident timeline cues"),
                check("anchor", true, "E0411")
        );
        return finish(dryRun, 1425, "RUNTIME_TIMELINE", tenantId, actor, checks, Map.of("sensors", sensors));
    }

    public Map<String, Object> cdrPlaybookTemplates(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = dry(body);
        List<String> playbooks = List.of("contain-host", "isolate-ns", "enrich-cve", "soc-handoff");
        List<Map<String, Object>> checks = new ArrayList<>();
        for (String p : playbooks) {
            checks.add(check(p, true, "playbook template cue"));
        }
        checks.add(check("not-soar", true, "templates only — not SOAR product"));
        checks.add(check("anchor", true, "E0412"));
        return finish(dryRun, 1426, "RUNTIME_CDR_PLAYBOOKS", tenantId, actor, checks,
                Map.of("playbooks", playbooks));
    }

    private Map<String, Object> finish(boolean dryRun, int wave, String audit, UUID tenantId, String actor,
                                      List<Map<String, Object>> checks, Map<String, Object> extra) {
        int failed = (int) checks.stream().filter(c -> !Boolean.TRUE.equals(c.get("passed"))).count();
        if (!dryRun) {
            auditService.record(audit, actor, "RuntimeCdrContinuity", String.valueOf(wave),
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
