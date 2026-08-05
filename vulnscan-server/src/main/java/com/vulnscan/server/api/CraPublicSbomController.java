package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CraPublicSbomService;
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

/** Wave 143 — CRA Art.20 public SBOM admin (sync/publish/summary). */
@RestController
@RequestMapping("/api/v1/compliance/cra/public-sboms")
public class CraPublicSbomController {

    private final CraPublicSbomService service;

    public CraPublicSbomController(CraPublicSbomService service) {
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
        out.put("publicSbom", data);
        return out;
    }
}
