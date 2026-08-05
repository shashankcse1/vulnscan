package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.engagement.ProductTypeSsoGroupService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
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
 * Wave 96 — Product Type SSO group → ACL bind lite.
 */
@RestController
@RequestMapping("/api/v1/product-types")
public class ProductTypeSsoGroupController {

    private final ProductTypeSsoGroupService ssoGroupService;

    public ProductTypeSsoGroupController(ProductTypeSsoGroupService ssoGroupService) {
        this.ssoGroupService = ssoGroupService;
    }

    @GetMapping("/sso-groups")
    public Map<String, Object> list(@RequestParam(required = false) String q,
                                    @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return ssoGroupService.list(AuthContext.tenantId(), q, limit);
    }

    @GetMapping("/sso-groups/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return ssoGroupService.summary(AuthContext.tenantId());
    }

    @PostMapping("/sso-groups/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return ssoGroupService.sync(body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/sso-groups/apply")
    public Map<String, Object> apply(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return ssoGroupService.apply(body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/sso-groups/export")
    public Map<String, Object> export(@RequestParam(defaultValue = "json") String format,
                                      @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return ssoGroupService.export(format, limit);
    }

    @GetMapping("/sso-groups/runs")
    public Map<String, Object> runs(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return ssoGroupService.runs(limit);
    }

    @GetMapping("/{id}/sso-groups")
    public Map<String, Object> bindings(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return ssoGroupService.listBindings(id);
        } catch (IllegalArgumentException e) {
            throw notFoundOrBad(e);
        }
    }

    @PostMapping("/{id}/sso-groups/bind")
    public Map<String, Object> bind(@PathVariable("id") UUID id,
                                    @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return ssoGroupService.bind(id, body == null ? Map.of() : body, AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw notFoundOrBad(e);
        }
    }

    @DeleteMapping("/{id}/sso-groups/{bindingId}")
    public Map<String, Object> unbind(@PathVariable("id") UUID id,
                                      @PathVariable("bindingId") UUID bindingId) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return ssoGroupService.unbind(id, bindingId, AuthContext.subject());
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
