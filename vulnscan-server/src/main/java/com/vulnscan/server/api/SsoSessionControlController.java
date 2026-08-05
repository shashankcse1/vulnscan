package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.server.security.AuthContext;
import com.vulnscan.server.security.SsoSessionControlService;
import jakarta.servlet.http.HttpServletRequest;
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
 * Wave 93 — IdP session control-plane lite (not a full OIDC IdP product).
 */
@RestController
@RequestMapping("/api/v1/auth")
public class SsoSessionControlController {

    private final SsoSessionControlService sessionControlService;

    public SsoSessionControlController(SsoSessionControlService sessionControlService) {
        this.sessionControlService = sessionControlService;
    }

    @GetMapping("/session")
    public Map<String, Object> current(HttpServletRequest request) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sessionControlService.current(bearer(request));
    }

    @PostMapping("/session/logout")
    public Map<String, Object> logout(HttpServletRequest request) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sessionControlService.logout(bearer(request), AuthContext.subject());
    }

    @GetMapping("/sessions")
    public Map<String, Object> list(@RequestParam(required = false) Boolean active,
                                    @RequestParam(required = false) String protocol,
                                    @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return sessionControlService.list(AuthContext.tenantId(), active, protocol, limit);
    }

    @GetMapping("/sessions/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.ADMIN);
        return sessionControlService.summary(AuthContext.tenantId());
    }

    @PostMapping("/sessions/{id}/revoke")
    public Map<String, Object> revoke(@PathVariable("id") UUID id,
                                      @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return sessionControlService.revoke(id, body == null ? Map.of() : body, AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/sessions/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return sessionControlService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/sessions/events")
    public Map<String, Object> events(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return sessionControlService.events(AuthContext.tenantId(), limit);
    }

    @GetMapping("/sessions/export")
    public Map<String, Object> export(@RequestParam(defaultValue = "json") String format,
                                      @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return sessionControlService.export(AuthContext.tenantId(), format, limit);
    }

    private static String bearer(HttpServletRequest request) {
        String h = request.getHeader("Authorization");
        if (h == null || !h.regionMatches(true, 0, "Bearer ", 0, 7)) return null;
        return h.substring(7).trim();
    }
}
