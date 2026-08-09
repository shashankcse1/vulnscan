package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.enhancement.EnhancementEvalBuyerEvidenceBoardService;
import com.vulnscan.engine.enhancement.EnhancementEvalBuyerService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 1304–1317 — Enhancement EVAL_BUYER / GA Phase 17. */
@RestController
public class EnhancementEvalBuyerPhase17Controller {

    private final EnhancementEvalBuyerService evalBuyerService;
    private final EnhancementEvalBuyerEvidenceBoardService boardService;

    public EnhancementEvalBuyerPhase17Controller(EnhancementEvalBuyerService evalBuyerService,
                                                 EnhancementEvalBuyerEvidenceBoardService boardService) {
        this.evalBuyerService = evalBuyerService;
        this.boardService = boardService;
    }

    @PostMapping("/api/v1/enhancements/eval/competitive-matrix")
    public Map<String, Object> competitive(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementEvalCompetitiveMatrix", evalBuyerService.competitiveMatrix(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/enhancements/eval/buyer-diligence")
    public Map<String, Object> diligence(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementEvalBuyerDiligence", evalBuyerService.buyerDiligence(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/enhancements/eval/roi-calculator")
    public Map<String, Object> roi(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementEvalRoiCalculator", evalBuyerService.roiCalculator(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/enhancements/eval/poc-checklist")
    public Map<String, Object> poc(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementEvalPocChecklist", evalBuyerService.pocChecklist(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/enhancements/ga/readiness")
    public Map<String, Object> ga(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementGaReadiness", evalBuyerService.gaReadiness(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/enhancements/eval-buyer/board")
    public Map<String, Object> board(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementEvalBuyerBoard", boardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
