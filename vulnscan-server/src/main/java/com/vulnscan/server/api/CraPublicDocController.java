package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CraPublicDocService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 151 — CRA public DoC admin (sync/publish/summary). */
@RestController
@RequestMapping("/api/v1/compliance/cra/public-docs")
public class CraPublicDocController {

    private final CraPublicDocService service;

    public CraPublicDocController(CraPublicDocService service) {
        this.service = service;
    }

    @PostMapping("/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/publish")
    public Map<String, Object> publish(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.publish(body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    e.getMessage() == null ? "bad request" : e.getMessage());
        }
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.summary(AuthContext.tenantId()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("publicDoc", data);
        return out;
    }
}
