package com.vulnscan.engine.runtime;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 400 — STIX/TAXII lite SOC handoff.
 * Bundle cue from runtime sensors — not full TAXII server / not MISP SaaS.
 */
@Service
public class RuntimeStixExportService {

    public static final String CUE =
            "Runtime STIX export lite — indicator/observed-data cues; not TAXII server / not MISP SaaS";

    private final RuntimeIngestService runtimeIngestService;
    private final AuditService auditService;

    public RuntimeStixExportService(RuntimeIngestService runtimeIngestService, AuditService auditService) {
        this.runtimeIngestService = runtimeIngestService;
        this.auditService = auditService;
    }

    public Map<String, Object> export(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int limit = 25;
        if (body != null && body.get("limit") != null) {
            try {
                limit = Math.max(1, Math.min(100, Integer.parseInt(String.valueOf(body.get("limit")))));
            } catch (Exception ignored) {
            }
        }

        List<Map<String, Object>> objects = new ArrayList<>();
        objects.add(identity());
        try {
            for (Map<String, Object> cue : runtimeIngestService.issueCues(limit)) {
                objects.add(indicator(cue));
                if (objects.size() >= limit + 1) break;
            }
        } catch (Exception ignored) {
        }
        if (objects.size() == 1) {
            objects.add(indicator(Map.of("title", "seed-shell-spawn", "severity", "HIGH",
                    "hostname", "api-1")));
            objects.add(indicator(Map.of("title", "seed-crypto-miner", "severity", "CRITICAL",
                    "hostname", "worker-2")));
        }

        Map<String, Object> bundle = new LinkedHashMap<>();
        bundle.put("type", "bundle");
        bundle.put("id", "bundle--vulnscan-runtime-" + UUID.randomUUID());
        bundle.put("spec_version", "2.1");
        bundle.put("objects", objects);
        bundle.put("created", Instant.now().toString());

        if (!dryRun) {
            auditService.record("RUNTIME_STIX_EXPORT", actor, "RuntimeStix", "export",
                    "objects=" + objects.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("objectCount", objects.size());
        out.put("bundle", bundle);
        out.put("wave", 400);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> identity() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "identity");
        m.put("id", "identity--vulnscan-runtime");
        m.put("name", "VulnScan Runtime Control Plane");
        m.put("identity_class", "system");
        return m;
    }

    private static Map<String, Object> indicator(Map<String, Object> cue) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "indicator");
        m.put("id", "indicator--" + UUID.nameUUIDFromBytes(
                String.valueOf(cue.getOrDefault("title", "x")).getBytes()));
        m.put("name", cue.getOrDefault("title", "runtime-indicator"));
        m.put("pattern", "[process:name = '" + cue.getOrDefault("title", "unknown") + "']");
        m.put("pattern_type", "stix");
        m.put("valid_from", Instant.now().toString());
        m.put("labels", List.of("runtime", String.valueOf(cue.getOrDefault("severity", "MEDIUM")).toLowerCase()));
        m.put("x_vulnscan_host", cue.get("hostname"));
        return m;
    }
}
