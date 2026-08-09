package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 471 — Support bundle generator lite.
 * Manifest of logs/config/version cues — not remote support SaaS / not RMM.
 */
@Service
public class SupportBundleService {

    public static final String CUE =
            "Support bundle lite — logs/config/version manifest cues; not remote support SaaS / not RMM";

    private final AuditService auditService;

    public SupportBundleService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> generate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> artifacts = new ArrayList<>();
        artifacts.add(art("version.json", "application/json", "build/version cues"));
        artifacts.add(art("actuator-health.json", "application/json", "/actuator/health"));
        artifacts.add(art("audit-sample.ndjson", "application/x-ndjson", "recent audit cues"));
        artifacts.add(art("config-redacted.yml", "text/yaml", "redacted application.yml cue"));
        artifacts.add(art("honest-gaps.json", "application/json", "leadership honest gaps"));

        if (!dryRun) {
            auditService.record("SUPPORT_BUNDLE_GENERATE", actor, "SupportBundle", "generate",
                    "artifacts=" + artifacts.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("artifactCount", artifacts.size());
        out.put("artifacts", artifacts);
        out.put("bundleId", "sb-" + Instant.now().getEpochSecond());
        out.put("redaction", "secrets stripped — force-secret-redaction cue");
        out.put("wave", 471);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> art(String name, String media, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("mediaType", media);
        m.put("detail", detail);
        return m;
    }
}
