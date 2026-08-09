package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.cnapp.AttackPathCanvasService;
import com.vulnscan.engine.external.ChainguardArt13BoardService;
import com.vulnscan.engine.external.ZizmorEvaluateService;
import com.vulnscan.engine.supplychain.GuacCollectorLiteService;
import com.vulnscan.engine.supplychain.ScorecardArt13EvidenceService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 371–375 — Supply-chain Phase 2b (Chainguard Art.13 / zizmor / canvas / Scorecard Art.13 / GUAC blast). */
@RestController
public class SupplyChainPhase2bController {

    private final ChainguardArt13BoardService chainguardArt13BoardService;
    private final ZizmorEvaluateService zizmorEvaluateService;
    private final AttackPathCanvasService attackPathCanvasService;
    private final ScorecardArt13EvidenceService scorecardArt13EvidenceService;
    private final GuacCollectorLiteService guacCollectorLiteService;

    public SupplyChainPhase2bController(ChainguardArt13BoardService chainguardArt13BoardService,
                                        ZizmorEvaluateService zizmorEvaluateService,
                                        AttackPathCanvasService attackPathCanvasService,
                                        ScorecardArt13EvidenceService scorecardArt13EvidenceService,
                                        GuacCollectorLiteService guacCollectorLiteService) {
        this.chainguardArt13BoardService = chainguardArt13BoardService;
        this.zizmorEvaluateService = zizmorEvaluateService;
        this.attackPathCanvasService = attackPathCanvasService;
        this.scorecardArt13EvidenceService = scorecardArt13EvidenceService;
        this.guacCollectorLiteService = guacCollectorLiteService;
    }

    @PostMapping("/api/v1/integrations/chainguard/art13/board")
    public Map<String, Object> chainguardBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("chainguardArt13Board", chainguardArt13BoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/design-tags/from-chainguard")
    public Map<String, Object> chainguardDesignTags(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craDesignTags", chainguardArt13BoardService.designTagsFromChainguard(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/integrations/zizmor/sync")
    public Map<String, Object> zizmorSync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("zizmorSync", zizmorEvaluateService.sync(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/integrations/zizmor/evaluate")
    public Map<String, Object> zizmorEval(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("zizmor", zizmorEvaluateService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/design-tags/from-zizmor")
    public Map<String, Object> zizmorDesignTags(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craDesignTags", zizmorEvaluateService.designTagsFromZizmor(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/cnapp/attack-paths/canvas")
    public Map<String, Object> attackPathCanvas(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("attackPathCanvas", attackPathCanvasService.canvas(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/design-tags/from-scorecard")
    public Map<String, Object> scorecardDesignTags(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craDesignTags", scorecardArt13EvidenceService.evidenceFromScorecard(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/supply-chain/guac/blast-radius")
    public Map<String, Object> guacBlast(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("guacBlastRadius", guacCollectorLiteService.blastRadius(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
