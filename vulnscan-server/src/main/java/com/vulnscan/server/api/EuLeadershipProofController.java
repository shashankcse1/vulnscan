package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.EuLeadershipProofService;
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
 * Waves 203–208 — EU leadership proof dashboard + history, threshold gate,
 * capsule seal, grade-drop alerts.
 */
@RestController
@RequestMapping("/api/v1/compliance/eu/proof")
public class EuLeadershipProofController {

    private final EuLeadershipProofService service;

    public EuLeadershipProofController(EuLeadershipProofService service) {
        this.service = service;
    }

    @GetMapping
    public Map<String, Object> proof() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.proof(AuthContext.tenantId()));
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

    /** Wave 204 — proof history. */
    @GetMapping("/history")
    public Map<String, Object> history(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.history(AuthContext.tenantId(), limit));
    }

    @PostMapping("/snapshot")
    public Map<String, Object> snapshot(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.snapshot(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    /** Wave 205 — reference threshold gate. */
    @GetMapping("/gate")
    public Map<String, Object> gateGet(@RequestParam(defaultValue = "manufacturer") String role) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.gate(AuthContext.tenantId(), role));
    }

    @PostMapping("/gate")
    public Map<String, Object> gatePost(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        String role = body == null || body.get("role") == null
                ? "manufacturer" : String.valueOf(body.get("role"));
        return wrap(service.gate(AuthContext.tenantId(), role));
    }

    /** Wave 206 — proof capsule links. */
    @GetMapping("/capsules")
    public Map<String, Object> capsules(@RequestParam(required = false) String status,
                                        @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.listCapsules(AuthContext.tenantId(), status, limit));
    }

    @GetMapping("/capsules/summary")
    public Map<String, Object> capsulesSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.capsuleSummary(AuthContext.tenantId()));
    }

    @GetMapping("/capsules/readiness")
    public Map<String, Object> capsulesReadiness() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.capsuleReadiness(AuthContext.tenantId()));
    }

    @PostMapping("/capsules/seal")
    public Map<String, Object> sealCapsule(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.sealCapsule(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/capsules/sync")
    public Map<String, Object> syncCapsules(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.syncCapsules(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    /** Wave 207 — grade-drop alerts. */
    @GetMapping("/alerts")
    public Map<String, Object> alerts(@RequestParam(required = false) String status,
                                      @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.listAlerts(AuthContext.tenantId(), status, limit));
    }

    @GetMapping("/alerts/summary")
    public Map<String, Object> alertsSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.alertSummary(AuthContext.tenantId()));
    }

    @PostMapping("/alerts/evaluate")
    public Map<String, Object> evaluateAlerts(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.evaluateAlerts(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/alerts/{id}/ack")
    public Map<String, Object> ackAlert(@PathVariable("id") UUID id,
                                        @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.ackAlert(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage() == null ? "bad request" : e.getMessage();
            HttpStatus st = msg.toLowerCase().contains("not found") ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
            throw new ResponseStatusException(st, msg);
        } catch (SecurityException e) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    e.getMessage() == null ? "forbidden" : e.getMessage());
        }
    }

    @PostMapping("/alerts/digest")
    public Map<String, Object> digest(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.digest(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/alerts/sync")
    public Map<String, Object> syncAlerts(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.syncAlerts(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    /** Wave 213 — reference deployment acceptance (gate + path + hashes + air-gap + isolation). */
    @PostMapping("/reference-acceptance")
    public Map<String, Object> referenceAcceptance(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.referenceAcceptance(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    /** Wave 220 — evaluator share pack (acceptance + anonymized export + counsel excerpt). */
    @PostMapping("/evaluator-share")
    public Map<String, Object> evaluatorShare(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.evaluatorShare(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    /** Wave 227 — evaluator share history. */
    @GetMapping("/evaluator-shares")
    public Map<String, Object> evaluatorShares(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.evaluatorShares(AuthContext.tenantId(), limit));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euProof", data);
        return out;
    }
}
