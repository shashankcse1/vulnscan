package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.core.entity.SuppressionEntity;
import com.vulnscan.engine.finding.FindingRetestService;
import com.vulnscan.engine.integrations.DefectDojoExportService;
import com.vulnscan.engine.portfolio.PortfolioService;
import com.vulnscan.engine.sla.SlaPolicyService;
import com.vulnscan.engine.suppress.SuppressionService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 40 — OSS program depth: SLA policy, exception lifecycle, portfolio health,
 * DefectDojo export/push, finding retest.
 */
@RestController
@RequestMapping("/api/v1")
public class OssProgramDepthController {

    private final SlaPolicyService slaPolicyService;
    private final SuppressionService suppressionService;
    private final PortfolioService portfolioService;
    private final DefectDojoExportService defectDojoExportService;
    private final FindingRetestService findingRetestService;

    public OssProgramDepthController(SlaPolicyService slaPolicyService,
                                     SuppressionService suppressionService,
                                     PortfolioService portfolioService,
                                     DefectDojoExportService defectDojoExportService,
                                     FindingRetestService findingRetestService) {
        this.slaPolicyService = slaPolicyService;
        this.suppressionService = suppressionService;
        this.portfolioService = portfolioService;
        this.defectDojoExportService = defectDojoExportService;
        this.findingRetestService = findingRetestService;
    }

    @GetMapping("/cnapp/sla/policy")
    public Map<String, Object> getSlaPolicy() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return slaPolicyService.get(AuthContext.tenantId());
    }

    @PutMapping("/cnapp/sla/policy")
    public Map<String, Object> putSlaPolicy(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return slaPolicyService.put(body, AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/suppressions/{id}/renew")
    public Map<String, Object> renewSuppression(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Instant expires = body == null || body.get("expiresOn") == null
                ? null : Instant.parse(String.valueOf(body.get("expiresOn")));
        String reason = body == null || body.get("reason") == null ? null : String.valueOf(body.get("reason"));
        SuppressionEntity e = suppressionService.renew(id, expires, reason, AuthContext.subject());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", e.getId().toString());
        out.put("fingerprint", e.getFingerprint());
        out.put("expiresOn", e.getExpiresOn() == null ? null : e.getExpiresOn().toString());
        out.put("status", e.getStatus());
        out.put("cue", "Exception renewed");
        return out;
    }

    @PostMapping("/exceptions/expire-sweep")
    public Map<String, Object> expireSweep() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return suppressionService.expireSweep(AuthContext.subject());
    }

    @GetMapping("/portfolio/health")
    public Map<String, Object> portfolioHealth() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return portfolioService.healthRollup(AuthContext.tenantId());
    }

    @GetMapping("/portfolio/{id}/health")
    public Map<String, Object> applicationHealth(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return portfolioService.healthFor(id);
    }

    @PostMapping("/integrations/defectdojo/export")
    public Map<String, Object> defectDojoExport(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return defectDojoExportService.export(body == null ? Map.of() : body);
    }

    @PostMapping("/integrations/defectdojo/push")
    public Map<String, Object> defectDojoPush(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return defectDojoExportService.push(body == null ? Map.of() : body, AuthContext.subject());
    }

    @PostMapping("/findings/{id}/retest")
    public Map<String, Object> retestFinding(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return findingRetestService.retest(id, AuthContext.subject());
    }
}
