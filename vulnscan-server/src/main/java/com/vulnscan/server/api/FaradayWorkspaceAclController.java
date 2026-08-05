package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.integrations.FaradayWorkspaceAclService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 97 — Faraday workspace members / ACL evaluate lite.
 */
@RestController
@RequestMapping("/api/v1/integrations/faraday")
public class FaradayWorkspaceAclController {

    private final FaradayWorkspaceAclService aclService;

    public FaradayWorkspaceAclController(FaradayWorkspaceAclService aclService) {
        this.aclService = aclService;
    }

    @GetMapping("/workspaces/{id}/members")
    public Map<String, Object> members(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return aclService.listMembers(id);
        } catch (IllegalArgumentException e) {
            throw notFoundOrBad(e);
        }
    }

    @PostMapping("/workspaces/{id}/members")
    public Map<String, Object> addMember(@PathVariable("id") UUID id,
                                         @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return aclService.addMember(id, body == null ? Map.of() : body, AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PutMapping("/workspaces/{id}/members/{memberId}")
    public Map<String, Object> setRole(@PathVariable("id") UUID id,
                                       @PathVariable("memberId") UUID memberId,
                                       @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return aclService.setRole(id, memberId, body == null ? Map.of() : body, AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw notFoundOrBad(e);
        }
    }

    @DeleteMapping("/workspaces/{id}/members/{memberId}")
    public Map<String, Object> deleteMember(@PathVariable("id") UUID id,
                                            @PathVariable("memberId") UUID memberId) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return aclService.deleteMember(id, memberId, AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw notFoundOrBad(e);
        }
    }

    @PostMapping("/workspaces/{id}/acl/evaluate")
    public Map<String, Object> evaluate(@PathVariable("id") UUID id,
                                        @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return aclService.evaluate(id, body == null ? Map.of() : body, AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/workspaces/{id}/acl/summary")
    public Map<String, Object> workspaceSummary(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return aclService.workspaceSummary(id);
        } catch (IllegalArgumentException e) {
            throw notFoundOrBad(e);
        }
    }

    @GetMapping("/workspaces/{id}/acl/export")
    public Map<String, Object> export(@PathVariable("id") UUID id,
                                      @RequestParam(defaultValue = "json") String format,
                                      @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return aclService.export(id, format, limit);
        } catch (IllegalArgumentException e) {
            throw notFoundOrBad(e);
        }
    }

    @GetMapping("/workspaces/acl/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return aclService.summary(AuthContext.tenantId());
    }

    @PostMapping({"/workspaces/acl/seed", "/workspaces/{id}/acl/seed"})
    public Map<String, Object> seed(@PathVariable(value = "id", required = false) UUID id,
                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> payload = body == null ? new LinkedHashMap<>() : new LinkedHashMap<>(body);
        if (id != null) payload.put("workspaceId", id.toString());
        try {
            return aclService.seed(payload, AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    private static ResponseStatusException notFoundOrBad(IllegalArgumentException e) {
        String msg = e.getMessage() == null ? "bad request" : e.getMessage();
        if (msg.toLowerCase().contains("not found") || msg.toLowerCase().contains("not in workspace")) {
            return new ResponseStatusException(HttpStatus.NOT_FOUND, msg);
        }
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, msg);
    }
}
