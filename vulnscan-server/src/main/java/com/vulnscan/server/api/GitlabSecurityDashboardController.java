package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.ci.GitlabSecurityDashboardService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;
import java.util.UUID;

/**
 * Wave 98 — GitLab Security Dashboard rollups lite.
 */
@RestController
@RequestMapping("/api/v1/ci/gitlab/security-dashboard")
public class GitlabSecurityDashboardController {

    private final GitlabSecurityDashboardService service;

    public GitlabSecurityDashboardController(GitlabSecurityDashboardService service) {
        this.service = service;
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.summary(AuthContext.tenantId());
    }

    @GetMapping("/projects")
    public Map<String, Object> projects(@RequestParam(required = false) String q,
                                        @RequestParam(required = false) String groupPath,
                                        @RequestParam(required = false) Boolean bound,
                                        @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.listProjects(AuthContext.tenantId(), q, groupPath, bound, limit);
    }

    @GetMapping("/rollups")
    public Map<String, Object> rollups(@RequestParam(defaultValue = "severity") String dimension,
                                       @RequestParam(required = false) String groupPath) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.rollups(AuthContext.tenantId(), dimension, groupPath);
    }

    @PostMapping("/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return service.sync(body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/projects/{id}/bind")
    public Map<String, Object> bind(@PathVariable("id") UUID id,
                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return service.bind(id, body == null ? Map.of() : body, AuthContext.subject());
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage() == null ? "bad request" : e.getMessage();
            HttpStatus status = msg.toLowerCase().contains("not found") ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
            throw new ResponseStatusException(status, msg);
        }
    }

    @GetMapping("/export")
    public Map<String, Object> export(@RequestParam(defaultValue = "json") String format,
                                      @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.export(AuthContext.tenantId(), format, limit);
    }

    @GetMapping("/runs")
    public Map<String, Object> runs(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.runs(limit);
    }

    @GetMapping("/snapshots")
    public Map<String, Object> snapshots(@RequestParam(required = false) UUID syncRunId,
                                         @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return service.snapshots(syncRunId, limit);
    }
}
