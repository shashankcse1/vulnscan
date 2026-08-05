package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CraSupportPeriodWatchService;
import com.vulnscan.engine.compliance.CraSupportWatchDigestDeepenService;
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

/** Wave 147 — CRA support-period expiry watch lite. */
@RestController
@RequestMapping("/api/v1/compliance/cra/support-watches")
public class CraSupportPeriodWatchController {

    private final CraSupportPeriodWatchService service;
    private final CraSupportWatchDigestDeepenService digestDeepenService;

    public CraSupportPeriodWatchController(CraSupportPeriodWatchService service,
                                           CraSupportWatchDigestDeepenService digestDeepenService) {
        this.service = service;
        this.digestDeepenService = digestDeepenService;
    }

    @GetMapping
    public Map<String, Object> list(@RequestParam(required = false) String status,
                                    @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.listWatches(AuthContext.tenantId(), status, limit));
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

    @PostMapping("/evaluate")
    public Map<String, Object> evaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/{id}/ack")
    public Map<String, Object> ack(@PathVariable("id") UUID id,
                                   @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.ack(id, body, AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage() == null ? "bad request" : e.getMessage();
            HttpStatus st = msg.toLowerCase().contains("not found") ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
            throw new ResponseStatusException(st, msg);
        }
    }

    @PostMapping("/digest")
    public Map<String, Object> digest(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.digest(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    /** Wave 157 — evaluate watches + fan-out digest schedule cue. */
    @GetMapping("/digest-deepen/summary")
    public Map<String, Object> digestDeepenSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrapDeepen(digestDeepenService.summary(AuthContext.tenantId()));
    }

    @GetMapping("/digest-deepen/readiness")
    public Map<String, Object> digestDeepenReadiness() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrapDeepen(digestDeepenService.readiness(AuthContext.tenantId()));
    }

    @PostMapping("/digest-deepen")
    public Map<String, Object> digestDeepen(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrapDeepen(digestDeepenService.evaluateAndDigest(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrapDeepen(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("supportWatchDigest", data);
        return out;
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("supportWatch", data);
        return out;
    }
}
