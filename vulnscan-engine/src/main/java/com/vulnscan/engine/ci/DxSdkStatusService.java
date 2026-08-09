package com.vulnscan.engine.ci;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 416 — OpenAPI / SDK status lite.
 * Documents SDK stub readiness — not full springdoc product / not GHAS DX portal.
 */
@Service
public class DxSdkStatusService {

    public static final String CUE =
            "DX SDK status lite — OpenAPI/SDK stub cues; not full springdoc portal / not GHAS DX";

    private final AuditService auditService;

    public DxSdkStatusService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> status(UUID tenantId, String actor) {
        List<Map<String, Object>> sdks = List.of(
                sdk("typescript", "samples/sdk/typescript/", "stub", true),
                sdk("python", "samples/sdk/python/", "stub", true),
                sdk("java", "vulnscan-cli", "cli", true));

        Map<String, Object> openapi = new LinkedHashMap<>();
        openapi.put("path", "/v3/api-docs");
        openapi.put("status", "OPTIONAL");
        openapi.put("cue", "Enable springdoc when packaging API docs — not required for gate");

        auditService.record("DX_SDK_STATUS", actor, "DxSdkStatus", "status",
                "sdks=" + sdks.size(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sdkCount", sdks.size());
        out.put("sdks", sdks);
        out.put("openapi", openapi);
        out.put("checkedAt", Instant.now().toString());
        out.put("wave", 416);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> sdk(String lang, String path, String kind, boolean ready) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("language", lang);
        m.put("path", path);
        m.put("kind", kind);
        m.put("ready", ready);
        return m;
    }
}
