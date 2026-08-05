package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CraTransparencyService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Wave 139 — CRA transparency admin (sync/config).
 */
@RestController
@RequestMapping("/api/v1/compliance/cra/transparency")
public class CraTransparencyController {

    private final CraTransparencyService service;

    public CraTransparencyController(CraTransparencyService service) {
        this.service = service;
    }

    @PostMapping("/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @GetMapping("/config")
    public Map<String, Object> config() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.getConfig(AuthContext.tenantId()));
    }

    @PutMapping("/config")
    public Map<String, Object> updateConfig(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.updateConfig(body, AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    e.getMessage() == null ? "bad request" : e.getMessage());
        }
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("transparency", data);
        return out;
    }
}
