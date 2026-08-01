package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.engagement.RemediationClosureService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.UUID;

/**
 * Wave 48 — remediation closure lite (engagement health/retest, campaign SLA/notify).
 */
@RestController
@RequestMapping("/api/v1")
public class RemediationClosureController {

    private final RemediationClosureService closureService;

    public RemediationClosureController(RemediationClosureService closureService) {
        this.closureService = closureService;
    }

    @GetMapping("/engagements/{id}/health")
    public Map<String, Object> engagementHealth(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return closureService.engagementHealth(id);
    }

    @PostMapping("/engagements/{id}/retest")
    public Map<String, Object> engagementRetest(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return closureService.engagementRetest(id, AuthContext.subject());
    }

    @GetMapping({"/campaigns/{id}/sla", "/cnapp/detect/campaigns/{id}/sla"})
    public Map<String, Object> campaignSla(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return closureService.campaignSla(id);
    }

    @PostMapping({"/campaigns/{id}/notify", "/cnapp/detect/campaigns/{id}/notify"})
    public Map<String, Object> campaignNotify(@PathVariable UUID id,
                                              @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return closureService.campaignNotify(id, body == null ? Map.of() : body, AuthContext.subject());
    }
}
