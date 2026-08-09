package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.supplychain.AllStarPolicyBridgeService;
import com.vulnscan.engine.supplychain.AttestationStoreLabService;
import com.vulnscan.engine.supplychain.GuacCollectorLiteService;
import com.vulnscan.engine.supplychain.OpenssfScorecardEvaluateService;
import com.vulnscan.engine.supplychain.ReleaseChecklistService;
import com.vulnscan.engine.supplychain.SlsaLevelTrackerService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 364–369 — Supply-chain Phase 2 (GUAC-lite / Scorecard / AllStar / SLSA / attest / release). */
@RestController
public class SupplyChainPhase2Controller {

    private final GuacCollectorLiteService guacService;
    private final OpenssfScorecardEvaluateService scorecardService;
    private final AllStarPolicyBridgeService allStarService;
    private final SlsaLevelTrackerService slsaTrackerService;
    private final AttestationStoreLabService attestationStoreService;
    private final ReleaseChecklistService releaseChecklistService;

    public SupplyChainPhase2Controller(GuacCollectorLiteService guacService,
                                       OpenssfScorecardEvaluateService scorecardService,
                                       AllStarPolicyBridgeService allStarService,
                                       SlsaLevelTrackerService slsaTrackerService,
                                       AttestationStoreLabService attestationStoreService,
                                       ReleaseChecklistService releaseChecklistService) {
        this.guacService = guacService;
        this.scorecardService = scorecardService;
        this.allStarService = allStarService;
        this.slsaTrackerService = slsaTrackerService;
        this.attestationStoreService = attestationStoreService;
        this.releaseChecklistService = releaseChecklistService;
    }

    @PostMapping("/api/v1/supply-chain/guac/collect")
    public Map<String, Object> guacCollect(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("guacCollect", guacService.collect(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/supply-chain/guac/query")
    public Map<String, Object> guacQuery(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("guacQuery", guacService.query(body == null ? Map.of() : body, AuthContext.tenantId()));
        return out;
    }

    @PostMapping("/api/v1/integrations/openssf-scorecard/sync")
    public Map<String, Object> scorecardSync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("openssfScorecardSync", scorecardService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/integrations/openssf-scorecard/evaluate")
    public Map<String, Object> scorecardEval(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("openssfScorecard", scorecardService.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/integrations/openssf-scorecard/summary")
    public Map<String, Object> scorecardSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return scorecardService.summary(AuthContext.tenantId());
    }

    @PostMapping("/api/v1/integrations/allstar/sync")
    public Map<String, Object> allStarSync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("allStarSync", allStarService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/integrations/allstar/evaluate")
    public Map<String, Object> allStarEval(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("allStar", allStarService.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/integrations/allstar/summary")
    public Map<String, Object> allStarSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return allStarService.summary(AuthContext.tenantId());
    }

    @PostMapping("/api/v1/supply-chain/slsa/level-tracker/sync")
    public Map<String, Object> slsaSync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("slsaLevelTrackerSync", slsaTrackerService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/supply-chain/slsa/level-tracker/board")
    public Map<String, Object> slsaBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("slsaLevelBoard", slsaTrackerService.board(body == null ? Map.of() : body,
                AuthContext.tenantId()));
        return out;
    }

    @PostMapping("/api/v1/supply-chain/attestations/store/sync")
    public Map<String, Object> attestSync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("attestationStoreSync", attestationStoreService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/supply-chain/attestations/store/inventory")
    public Map<String, Object> attestInventory(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("attestationStore", attestationStoreService.inventory(body == null ? Map.of() : body,
                AuthContext.tenantId()));
        return out;
    }

    @PostMapping("/api/v1/supply-chain/release-checklist/evaluate")
    public Map<String, Object> releaseChecklist(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("releaseChecklist", releaseChecklistService.evaluate(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
