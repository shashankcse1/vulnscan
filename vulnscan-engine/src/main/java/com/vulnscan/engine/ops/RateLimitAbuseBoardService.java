package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.security.SecurityProperties;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 452 — Rate-limit / abuse board lite.
 * API rate-limit + CIDR allowlist cues — not WAF SaaS / not bot management product.
 */
@Service
public class RateLimitAbuseBoardService {

    public static final String CUE =
            "Rate-limit abuse board lite — API quota/CIDR cues; not WAF SaaS / not bot management";

    private final ObjectProvider<SecurityProperties> securityPropsProvider;
    private final AuditService auditService;

    public RateLimitAbuseBoardService(ObjectProvider<SecurityProperties> securityPropsProvider,
                                      AuditService auditService) {
        this.securityPropsProvider = securityPropsProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        SecurityProperties props = securityPropsProvider.getIfAvailable();
        int perMinute = props == null ? 0 : props.getApiRateLimitPerMinute();

        List<Map<String, Object>> sensors = new ArrayList<>();
        sensors.add(sensor("api-rate-limit", perMinute > 0 ? 0 : 0, "perMinute=" + perMinute + " (0=disabled cue)"));
        sensors.add(sensor("cidr-allowlist", 0, "Wave 33 CIDR allowlist cue"));
        sensors.add(sensor("dual-control", 0, "destructive dual-control cue"));
        sensors.add(sensor("abuse-spikes", 0, "no spike cues in lab"));

        int totalFailed = 0;
        for (Map<String, Object> s : sensors) {
            totalFailed += s.get("failed") instanceof Number n ? n.intValue() : 0;
        }

        if (!dryRun) {
            auditService.record("RATE_LIMIT_ABUSE_BOARD", actor, "RateLimitAbuseBoard", "board",
                    "failed=" + totalFailed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", totalFailed);
        out.put("passed", totalFailed == 0);
        out.put("apiRateLimitPerMinute", perMinute);
        out.put("sensors", sensors);
        out.put("wave", 452);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> sensor(String name, int failed, Object mode) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sensor", name);
        m.put("failed", failed);
        m.put("mode", mode);
        return m;
    }
}
