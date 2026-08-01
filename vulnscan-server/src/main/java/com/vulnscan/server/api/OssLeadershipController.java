package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.engagement.EngagementProgramService;
import com.vulnscan.engine.engagement.EngagementService;
import com.vulnscan.engine.portfolio.PortfolioService;
import com.vulnscan.engine.security.ApiTokenService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 30 — OSS leadership pack: API-token CRUD, DT portfolio, DD engagement lite.
 * Wave 56 — engagement lifecycle, metrics, checklist.
 */
@RestController
@RequestMapping("/api/v1")
public class OssLeadershipController {

    private final ApiTokenService apiTokenService;
    private final PortfolioService portfolioService;
    private final EngagementService engagementService;
    private final EngagementProgramService engagementProgramService;

    public OssLeadershipController(ApiTokenService apiTokenService,
                                   PortfolioService portfolioService,
                                   EngagementService engagementService,
                                   EngagementProgramService engagementProgramService) {
        this.apiTokenService = apiTokenService;
        this.portfolioService = portfolioService;
        this.engagementService = engagementService;
        this.engagementProgramService = engagementProgramService;
    }

    // --- API tokens ---

    @GetMapping("/api-tokens")
    public List<Map<String, Object>> listTokens() {
        AuthContext.requireAtLeast(Role.ADMIN);
        return apiTokenService.list(AuthContext.tenantId());
    }

    @PostMapping("/api-tokens")
    public Map<String, Object> createToken(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        String name = body == null ? null : String.valueOf(body.getOrDefault("name", ""));
        String role = body == null || body.get("role") == null ? "ANALYST" : String.valueOf(body.get("role"));
        Instant expiresAt = null;
        if (body != null && body.get("expiresAt") != null && !String.valueOf(body.get("expiresAt")).isBlank()) {
            expiresAt = Instant.parse(String.valueOf(body.get("expiresAt")));
        }
        UUID tenantId = AuthContext.tenantId();
        if (body != null && body.get("tenantId") != null && !String.valueOf(body.get("tenantId")).isBlank()) {
            tenantId = UUID.fromString(String.valueOf(body.get("tenantId")));
        }
        return apiTokenService.create(name, role, expiresAt, tenantId, AuthContext.subject());
    }

    @DeleteMapping("/api-tokens/{id}")
    public Map<String, Object> revokeToken(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return apiTokenService.revoke(id, AuthContext.subject());
    }

    @PostMapping("/api-tokens/{id}/rotate")
    public Map<String, Object> rotateToken(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return apiTokenService.rotate(id, AuthContext.subject());
    }

    // --- Portfolio (Dependency-Track style) ---

    @GetMapping("/portfolio")
    public Map<String, Object> portfolio() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return portfolioService.summary(AuthContext.tenantId());
    }

    @GetMapping("/portfolio/components")
    public Map<String, Object> components(@RequestParam(required = false) String q,
                                          @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return portfolioService.components(q, limit);
    }

    @GetMapping("/applications/{id}/sboms")
    public List<Map<String, Object>> appSboms(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return portfolioService.applicationSboms(id);
    }

    @PostMapping("/applications/{id}/sboms/{sbomId}")
    public Map<String, Object> linkSbom(@PathVariable UUID id, @PathVariable UUID sbomId) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return portfolioService.linkSbom(id, sbomId);
    }

    @DeleteMapping("/applications/{id}/sboms/{sbomId}")
    public Map<String, Object> unlinkSbom(@PathVariable UUID id, @PathVariable UUID sbomId) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return portfolioService.unlinkSbom(id, sbomId);
    }

    // --- Engagements (DefectDojo Product→Engagement) ---

    @GetMapping("/engagements")
    public List<Map<String, Object>> engagements(@RequestParam(required = false) UUID applicationId) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return engagementService.list(applicationId, AuthContext.tenantId());
    }

    @GetMapping("/engagements/{id}")
    public Map<String, Object> engagement(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return engagementService.get(id);
    }

    @PostMapping("/engagements")
    public Map<String, Object> createEngagement(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementService.create(body, AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/engagements/{id}/findings")
    public Map<String, Object> addFindings(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        List<String> ids = new ArrayList<>();
        if (body != null && body.get("findingIds") instanceof List<?> list) {
            for (Object o : list) {
                if (o != null) ids.add(o.toString());
            }
        }
        return engagementService.addFindings(id, ids, AuthContext.subject());
    }

    @PostMapping("/engagements/{id}/transition")
    public Map<String, Object> transitionEngagement(@PathVariable UUID id,
                                                    @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementProgramService.transition(id, body == null ? Map.of() : body, AuthContext.subject());
    }

    @PostMapping("/engagements/{id}/reopen")
    public Map<String, Object> reopenEngagement(@PathVariable UUID id,
                                                @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementProgramService.reopen(id, body == null ? Map.of() : body, AuthContext.subject());
    }

    @GetMapping("/engagements/{id}/metrics")
    public Map<String, Object> engagementMetrics(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return engagementProgramService.metrics(id);
    }

    @GetMapping("/engagements/{id}/checklist")
    public Map<String, Object> checklist(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return engagementProgramService.listChecklist(id);
    }

    @PostMapping("/engagements/{id}/checklist")
    public Map<String, Object> addChecklist(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementProgramService.addChecklistItem(id, body == null ? Map.of() : body, AuthContext.subject());
    }

    @PostMapping("/engagements/{id}/checklist/{itemId}/complete")
    public Map<String, Object> completeChecklist(@PathVariable UUID id, @PathVariable UUID itemId) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementProgramService.completeChecklistItem(id, itemId, AuthContext.subject());
    }

    @PostMapping("/engagements/{id}/checklist/{itemId}/reopen")
    public Map<String, Object> reopenChecklist(@PathVariable UUID id, @PathVariable UUID itemId) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementProgramService.reopenChecklistItem(id, itemId, AuthContext.subject());
    }
}
