package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.engine.agent.AgentPolicyService;
import com.vulnscan.engine.service.ScanService;
import com.vulnscan.server.dto.ScanResponse;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Thin endpoints for agent coverage policy discovery and quick-start IMPORT/REGISTRY scans.
 */
@RestController
@RequestMapping("/api/v1")
public class AgentPolicyController {

    private final AgentPolicyService agentPolicyService;
    private final ScanService scanService;

    public AgentPolicyController(AgentPolicyService agentPolicyService, ScanService scanService) {
        this.agentPolicyService = agentPolicyService;
        this.scanService = scanService;
    }

    /** List installed agent coverage policy packs (see DESIGN §7.7 policy pack format). */
    @GetMapping("/policies/agents")
    public Map<String, Object> agentPolicies() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("policyDir", agentPolicyService.policyDir());
        out.put("defaultPack", agentPolicyService.defaultPack());
        out.put("packs", agentPolicyService.listPacks());
        return out;
    }

    @PostMapping("/imports")
    public ResponseEntity<ScanResponse> createImport(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        String target = stringValue(body, "target");
        if (target == null || target.isBlank()) {
            return ResponseEntity.badRequest().build();
        }
        Map<String, String> options = optionsFromBody(body);
        String format = stringValue(body, "format");
        if (format == null || format.isBlank()) {
            format = options.get("format");
        }
        if (format != null && !format.isBlank()) {
            options.put("format", format);
        }
        return runScan(ScanTargetType.IMPORT, target, options, boolValue(body, "wait", false));
    }

    @PostMapping("/registries/scan")
    public ResponseEntity<ScanResponse> scanRegistry(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        String target = stringValue(body, "target");
        if (target == null || target.isBlank()) {
            return ResponseEntity.badRequest().build();
        }
        return runScan(ScanTargetType.REGISTRY, target, optionsFromBody(body), boolValue(body, "wait", false));
    }

    /**
     * Builds the scan options map from the request body: any {@code options} map is copied
     * over first (so callers can pass arbitrary scanner options), then a top-level {@code tags}
     * string/list is applied on top (falling back to {@code options.tags} when not set at the
     * top level) so it isn't silently dropped — see e.g. {@code RegistryScanner}'s
     * {@code request.option("tags", "")} read.
     */
    private static Map<String, String> optionsFromBody(Map<String, Object> body) {
        Map<String, String> options = new LinkedHashMap<>();
        if (body != null && body.get("options") instanceof Map<?, ?> raw) {
            raw.forEach((k, v) -> {
                if (k != null && v != null) options.put(k.toString(), v.toString());
            });
        }
        String tags = stringValue(body, "tags");
        if (tags != null && !tags.isBlank()) {
            options.put("tags", tags);
        }
        return options;
    }

    private ResponseEntity<ScanResponse> runScan(ScanTargetType type, String target, Map<String, String> options, boolean wait) {
        UUID tenantId = AuthContext.tenantId();
        if (wait) {
            ScanJobEntity job = scanService.createAndRun(type, target, options, tenantId);
            return ResponseEntity.ok(ScanResponse.from(job));
        }
        ScanJobEntity job = scanService.createScan(type, target, options, tenantId);
        scanService.executeAsync(job.getId());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(ScanResponse.from(job));
    }

    private static String stringValue(Map<String, Object> body, String key) {
        if (body == null) return null;
        Object v = body.get(key);
        return v == null ? null : v.toString();
    }

    private static boolean boolValue(Map<String, Object> body, String key, boolean def) {
        if (body == null) return def;
        Object v = body.get(key);
        if (v == null) return def;
        if (v instanceof Boolean b) return b;
        return Boolean.parseBoolean(v.toString());
    }
}
