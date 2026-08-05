package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.EuSlaOperationsBoardService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 168 — continuous EU SLA operations board lite. */
@RestController
@RequestMapping("/api/v1/compliance/eu/sla-board")
public class EuSlaOperationsBoardController {

    private final EuSlaOperationsBoardService service;

    public EuSlaOperationsBoardController(EuSlaOperationsBoardService service) {
        this.service = service;
    }

    @GetMapping
    public Map<String, Object> list(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.listBoard(AuthContext.tenantId(), limit));
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.summary(AuthContext.tenantId()));
    }

    @GetMapping("/readiness")
    public Map<String, Object> readiness() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.readiness(AuthContext.tenantId()));
    }

    @PostMapping("/refresh")
    public Map<String, Object> refresh(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.refresh(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euSlaBoard", data);
        return out;
    }
}
