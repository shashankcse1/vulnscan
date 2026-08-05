package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.sbom.DtTeamAclService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;
import java.util.UUID;

/**
 * Wave 81 — Dependency-Track teams / project ACL / notification rules lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/dependency-track")
public class DtTeamAclController {

    private final DtTeamAclService dtTeamAclService;

    public DtTeamAclController(DtTeamAclService dtTeamAclService) {
        this.dtTeamAclService = dtTeamAclService;
    }

    @GetMapping("/teams")
    public Map<String, Object> listTeams(@RequestParam(required = false) String q,
                                         @RequestParam(required = false) Boolean bound,
                                         @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return dtTeamAclService.listTeams(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/teams/summary")
    public Map<String, Object> teamsSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return dtTeamAclService.teamsSummary(AuthContext.tenantId());
    }

    @PostMapping("/teams/sync")
    public Map<String, Object> syncTeams(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return dtTeamAclService.syncTeams(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/teams/{id}/bind")
    public Map<String, Object> bindTeam(@PathVariable("id") UUID id,
                                        @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return dtTeamAclService.bindTeam(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/notifications")
    public Map<String, Object> listNotifications(@RequestParam(required = false) String q,
                                                 @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return dtTeamAclService.listNotifications(AuthContext.tenantId(), q, limit);
    }

    @PostMapping("/notifications/sync")
    public Map<String, Object> syncNotifications(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return dtTeamAclService.syncNotifications(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/notifications/preview")
    public Map<String, Object> previewNotifications(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return dtTeamAclService.previewNotifications(body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/projects/{id}/acl")
    public Map<String, Object> getAcl(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return dtTeamAclService.getProjectAcl(id, AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PutMapping("/projects/{id}/acl")
    public Map<String, Object> putAcl(@PathVariable("id") UUID id,
                                      @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return dtTeamAclService.putProjectAcl(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/acl/seed")
    public Map<String, Object> seedAcl(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return dtTeamAclService.seedAclDemo(body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }
}
