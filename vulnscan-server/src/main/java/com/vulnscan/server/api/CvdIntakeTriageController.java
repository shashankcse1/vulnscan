package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CvdIntakeTriageService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/** Wave 162 — CVD reporter intake triage / abuse cues lite. */
@RestController
@RequestMapping("/api/v1/compliance/cvd/intake/triage")
public class CvdIntakeTriageController {

    private final CvdIntakeTriageService service;

    public CvdIntakeTriageController(CvdIntakeTriageService service) {
        this.service = service;
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.summary(AuthContext.tenantId()));
    }

    @PostMapping("/evaluate")
    public Map<String, Object> evaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/{id}/spam")
    public Map<String, Object> spam(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.markSpam(id, AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            throw notFoundOrBad(e);
        }
    }

    @PostMapping("/{id}/unspam")
    public Map<String, Object> unspam(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.unspam(id, AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            throw notFoundOrBad(e);
        }
    }

    private static ResponseStatusException notFoundOrBad(IllegalArgumentException e) {
        String msg = e.getMessage() == null ? "bad request" : e.getMessage();
        HttpStatus st = msg.toLowerCase().contains("not found") ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
        return new ResponseStatusException(st, msg);
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("cvdTriage", data);
        return out;
    }
}
