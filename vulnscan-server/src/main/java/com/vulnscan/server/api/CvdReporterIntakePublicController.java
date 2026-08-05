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
 * Wave 144 — public CVD reporter intake (anonymous POST/GET meta).
 */
@RestController
@RequestMapping("/api/v1/public/cra/report")
public class CvdReporterIntakePublicController {

    private final CvdReporterIntakeService service;

    public CvdReporterIntakePublicController(CvdReporterIntakeService service) {
        this.service = service;
    }

    @GetMapping("/meta")
    public Map<String, Object> meta() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.reportMeta(AuthContext.tenantId()));
    }

    @PostMapping
    public Map<String, Object> report(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return wrap(service.submitReport(body, AuthContext.tenantId()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    e.getMessage() == null ? "bad request" : e.getMessage());
        }
    }

    /** Wave 280/287 — public redacted CVD reporter status by opaque tracking token. */
    @GetMapping("/status")
    public Map<String, Object> status(@RequestParam("token") String token,
                                      @RequestParam(defaultValue = "en") String lang) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return wrap(service.publicStatus(token, AuthContext.tenantId(), lang));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,
                    e.getMessage() == null ? "not found" : e.getMessage());
        }
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("intake", data);
        return out;
    }
}
