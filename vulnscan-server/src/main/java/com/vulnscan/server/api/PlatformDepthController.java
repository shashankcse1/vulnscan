package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.graph.Neo4jGraphService;
import com.vulnscan.engine.iast.IastAgentRegistryService;
import com.vulnscan.engine.security.SecurityProperties;
import com.vulnscan.server.security.AuthContext;
import com.vulnscan.server.security.ClientCertAuthFilter;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Wave 35 — platform depth: mTLS status, Neo4j Cypher, IAST agent registry.
 */
@RestController
@RequestMapping("/api/v1")
public class PlatformDepthController {

    private final SecurityProperties securityProperties;
    private final Neo4jGraphService neo4jGraphService;
    private final IastAgentRegistryService iastAgentRegistryService;

    public PlatformDepthController(SecurityProperties securityProperties,
                                   Neo4jGraphService neo4jGraphService,
                                   IastAgentRegistryService iastAgentRegistryService) {
        this.securityProperties = securityProperties;
        this.neo4jGraphService = neo4jGraphService;
        this.iastAgentRegistryService = iastAgentRegistryService;
    }

    @GetMapping("/admin/mtls")
    public Map<String, Object> mtlsStatus(HttpServletRequest request) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("required", securityProperties.isMtlsRequired());
        m.put("allowedDnCount", securityProperties.getMtlsAllowedDns() == null
                ? 0 : securityProperties.getMtlsAllowedDns().size());
        m.put("allowedDns", securityProperties.getMtlsAllowedDns());
        Object verified = request.getAttribute(ClientCertAuthFilter.ATTR_VERIFIED);
        Object dn = request.getAttribute(ClientCertAuthFilter.ATTR_CLIENT_DN);
        if (verified == null) {
            var info = ClientCertAuthFilter.resolve(request);
            m.put("requestVerified", info.verified());
            m.put("clientDn", info.dn());
        } else {
            m.put("requestVerified", Boolean.TRUE.equals(verified));
            m.put("clientDn", dn == null ? null : dn.toString());
        }
        m.put("cue", "Ingress mTLS — set VULNSCAN_MTLS_REQUIRED + nginx ssl-client-verify; see deploy/k8s/ingress-mtls.yaml");
        return m;
    }

    @GetMapping("/inventory/graph/neo4j/status")
    public Map<String, Object> neo4jStatus() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return neo4jGraphService.status();
    }

    @PostMapping("/inventory/graph/neo4j/sync")
    public Map<String, Object> neo4jSync() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return neo4jGraphService.sync(AuthContext.subject());
    }

    @PostMapping("/inventory/graph/cypher")
    public Map<String, Object> cypher(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        String query = body == null ? null : String.valueOf(body.getOrDefault("query", ""));
        @SuppressWarnings("unchecked")
        Map<String, Object> params = body != null && body.get("params") instanceof Map<?, ?> raw
                ? (Map<String, Object>) raw : Map.of();
        return neo4jGraphService.runCypher(query, params);
    }

    @GetMapping("/iast/agents")
    public List<Map<String, Object>> iastAgents(@RequestParam(required = false) String language) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return iastAgentRegistryService.list(language);
    }

    @GetMapping("/iast/agents/summary")
    public Map<String, Object> iastAgentsSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return iastAgentRegistryService.summary();
    }
}
