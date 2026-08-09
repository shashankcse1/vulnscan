package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.AspmFindingLifecycleService;
import com.vulnscan.engine.ops.AspmFindingLifecycleEvidenceBoardService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 1360–1373 — ASPM Finding Lifecycle Phase 21. */
@RestController
public class AspmFindingLifecyclePhase21Controller {

    private final AspmFindingLifecycleService lifecycleService;
    private final AspmFindingLifecycleEvidenceBoardService boardService;

    public AspmFindingLifecyclePhase21Controller(AspmFindingLifecycleService lifecycleService,
                                                 AspmFindingLifecycleEvidenceBoardService boardService) {
        this.lifecycleService = lifecycleService;
        this.boardService = boardService;
    }

    @PostMapping("/api/v1/compliance/aspm/parser/universal-spi")
    public Map<String, Object> parser(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("aspmUniversalParserSpi", lifecycleService.universalParserSpi(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/aspm/fingerprint/v2")
    public Map<String, Object> fingerprint(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("aspmFingerprintV2", lifecycleService.fingerprintV2(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/aspm/severity/rule-dsl")
    public Map<String, Object> severity(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("aspmSeverityRuleDsl", lifecycleService.severityRuleDsl(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/aspm/risk/bulk-acceptance")
    public Map<String, Object> bulkAccept(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("aspmBulkRiskAcceptance", lifecycleService.bulkRiskAcceptance(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/aspm/duplicate/merge")
    public Map<String, Object> merge(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("aspmDuplicateMerge", lifecycleService.duplicateMerge(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/aspm/reimport/idempotency")
    public Map<String, Object> reimport(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("aspmReimportIdempotency", lifecycleService.reimportIdempotency(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/aspm/active-set/semantics")
    public Map<String, Object> activeSet(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("aspmActiveSetSemantics", lifecycleService.activeSetSemantics(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/aspm/ownership/inheritance")
    public Map<String, Object> ownership(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("aspmOwnershipInheritance", lifecycleService.ownershipInheritance(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/aspm/sla/clocks")
    public Map<String, Object> sla(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("aspmFindingSlaClocks", lifecycleService.findingSlaClocks(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/aspm/assignment/queues")
    public Map<String, Object> queues(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("aspmAssignmentQueues", lifecycleService.assignmentQueues(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/aspm/triage/playbooks")
    public Map<String, Object> playbooks(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("aspmAutoTriagePlaybooks", lifecycleService.autoTriagePlaybooks(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/ops/aspm-lifecycle/board")
    public Map<String, Object> board(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("aspmFindingLifecycleBoard", boardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(String key, Map<String, Object> value) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(key, value);
        return out;
    }
}
