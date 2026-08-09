package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.DoraIctContinuityService;
import com.vulnscan.engine.ops.DoraIctContinuityEvidenceBoardService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 1332–1345 — DORA ICT Continuity Phase 19. */
@RestController
public class DoraIctContinuityPhase19Controller {

    private final DoraIctContinuityService continuityService;
    private final DoraIctContinuityEvidenceBoardService boardService;

    public DoraIctContinuityPhase19Controller(DoraIctContinuityService continuityService,
                                              DoraIctContinuityEvidenceBoardService boardService) {
        this.continuityService = continuityService;
        this.boardService = boardService;
    }

    @PostMapping("/api/v1/compliance/dora/ict/risk-register")
    public Map<String, Object> register(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("doraIctRiskRegister", continuityService.ictRiskRegister(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/dora/tlpt/scope-planner")
    public Map<String, Object> tlptScope(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("doraTlptScopePlanner", continuityService.tlptScopePlanner(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/dora/tpp/concentration-board")
    public Map<String, Object> tpp(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("doraTppConcentrationBoard", continuityService.tppConcentrationBoard(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/dora/tpp/exit-checklist")
    public Map<String, Object> exit(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("doraTppExitChecklist", continuityService.tppExitChecklist(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/dora/incident/major-pack")
    public Map<String, Object> major(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("doraMajorIncidentPack", continuityService.majorIncidentPack(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/dora/resilience/testing-calendar")
    public Map<String, Object> calendar(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("doraResilienceTestingCalendar", continuityService.resilienceTestingCalendar(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/dora/tlpt/readiness-scorer")
    public Map<String, Object> readiness(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("doraTlptReadinessScorer", continuityService.tlptReadinessScorer(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/dora/register/information-export")
    public Map<String, Object> infoExport(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("doraInformationRegisterExport", continuityService.informationRegisterExport(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/dora/entity/multi-rollup")
    public Map<String, Object> multi(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("doraMultiEntityRollup", continuityService.multiEntityRollup(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/dora/bia/template-pack")
    public Map<String, Object> bia(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("doraBiaTemplatePack", continuityService.biaTemplatePack(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/ops/dora-ict/board")
    public Map<String, Object> board(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("doraIctContinuityBoard", boardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(String key, Map<String, Object> value) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(key, value);
        return out;
    }
}
