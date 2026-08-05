package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CvdReporterIntakeService;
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

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 144 — admin CVD reporter intake management.
 */
@RestController
@RequestMapping("/api/v1/compliance/cvd/intake")
public class CvdReporterIntakeController {

    private final CvdReporterIntakeService service;

    public CvdReporterIntakeController(CvdReporterIntakeService service) {
        this.service = service;
    }

    @GetMapping
    public Map<String, Object> list(@RequestParam(required = false) String status,
                                    @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.listIntake(AuthContext.tenantId(), status, limit));
    }

    @PostMapping("/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.syncIntake(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/{id}/accept")
    public Map<String, Object> accept(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.acceptSubmission(id, AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage() == null ? "bad request" : e.getMessage();
            HttpStatus st = msg.toLowerCase().contains("not found") ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
            throw new ResponseStatusException(st, msg);
        }
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("intake", data);
        return out;
    }
}
