package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.engagement.ProductTypeAclService;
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

import java.util.Map;
import java.util.UUID;

/**
 * Wave 95 — DefectDojo Product Type members / ACL evaluate lite.
 */
@RestController
@RequestMapping("/api/v1/product-types")
public class ProductTypeAclController {

    private final ProductTypeAclService aclService;

    public ProductTypeAclController(ProductTypeAclService aclService) {
        this.aclService = aclService;
    }

    @GetMapping("/{id}/members")
    public Map<String, Object> members(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return aclService.listMembers(id);
        } catch (IllegalArgumentException e) {
            throw notFoundOrBad(e);
        }
    }

    @PostMapping("/{id}/members")
    public Map<String, Object> addMember(@PathVariable("id") UUID id,
                                         @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return aclService.addMember(id, body == null ? Map.of() : body, AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PutMapping("/{id}/members/{memberId}")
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

    @DeleteMapping("/{id}/members/{memberId}")
    public Map<String, Object> deleteMember(@PathVariable("id") UUID id,
                                            @PathVariable("memberId") UUID memberId) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return aclService.deleteMember(id, memberId, AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw notFoundOrBad(e);
        }
    }

    @GetMapping("/{id}/acl/summary")
    public Map<String, Object> aclSummary(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return aclService.summary(id);
        } catch (IllegalArgumentException e) {
            throw notFoundOrBad(e);
        }
    }

    @PostMapping("/{id}/acl/evaluate")
    public Map<String, Object> evaluate(@PathVariable("id") UUID id,
                                        @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return aclService.evaluate(id, body == null ? Map.of() : body, AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/{id}/acl/evaluations")
    public Map<String, Object> evaluations(@PathVariable("id") UUID id,
                                           @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return aclService.evaluations(id, limit);
        } catch (IllegalArgumentException e) {
            throw notFoundOrBad(e);
        }
    }

    @GetMapping("/{id}/acl/export")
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

    @PostMapping({"/acl/seed", "/{id}/acl/seed"})
    public Map<String, Object> seed(@PathVariable(value = "id", required = false) UUID id,
                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> payload = body == null ? new java.util.LinkedHashMap<>() : new java.util.LinkedHashMap<>(body);
        if (id != null) payload.put("productTypeId", id.toString());
        try {
            return aclService.seed(payload, AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/acl/effective")
    public Map<String, Object> effective(@RequestParam UUID applicationId,
                                         @RequestParam(required = false) String subject) {
        AuthContext.requireAtLeast(Role.VIEWER);
        String sub = subject == null || subject.isBlank() ? AuthContext.subject() : subject;
        try {
            return aclService.effective(applicationId, sub);
        } catch (IllegalArgumentException e) {
            throw notFoundOrBad(e);
        }
    }

    private static ResponseStatusException notFoundOrBad(IllegalArgumentException e) {
        String msg = e.getMessage() == null ? "bad request" : e.getMessage();
        if (msg.toLowerCase().contains("not found") || msg.toLowerCase().contains("not in product")) {
            return new ResponseStatusException(HttpStatus.NOT_FOUND, msg);
        }
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, msg);
    }
}
