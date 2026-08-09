package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.SupplyChainContinuityService;
import com.vulnscan.engine.ops.SupplyChainContinuityEvidenceBoardService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 1388–1401 — Supply-Chain Continuity Phase 23. */
@RestController
public class SupplyChainContinuityPhase23Controller {

    private final SupplyChainContinuityService continuityService;
    private final SupplyChainContinuityEvidenceBoardService boardService;

    public SupplyChainContinuityPhase23Controller(SupplyChainContinuityService continuityService,
                                                  SupplyChainContinuityEvidenceBoardService boardService) {
        this.continuityService = continuityService;
        this.boardService = boardService;
    }

    @PostMapping("/api/v1/compliance/supply/guac/collector-adapter")
    public Map<String, Object> guac(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("supplyGuacCollectorAdapter", continuityService.guacCollectorAdapter(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/supply/blast-radius/query")
    public Map<String, Object> blast(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("supplyBlastRadiusQuery", continuityService.blastRadiusQuery(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/supply/slsa/level-tracker")
    public Map<String, Object> slsa(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("supplySlsaLevelTracker", continuityService.slsaLevelTracker(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/supply/attestation/intoto-store")
    public Map<String, Object> intoto(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("supplyIntotoAttestationStore", continuityService.intotoAttestationStore(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/supply/cosign/keyring-policy")
    public Map<String, Object> cosign(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("supplyCosignKeyringPolicy", continuityService.cosignKeyringPolicy(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/supply/scorecard/trend")
    public Map<String, Object> scorecard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("supplyScorecardTrend", continuityService.scorecardTrend(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/supply/allstar/posture-sync")
    public Map<String, Object> allStar(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("supplyAllStarPostureSync", continuityService.allStarPostureSync(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/supply/zizmor/actions-bridge")
    public Map<String, Object> zizmor(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("supplyZizmorActionsBridge", continuityService.zizmorActionsBridge(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/supply/release/attestation-checklist")
    public Map<String, Object> release(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("supplyReleaseAttestationChecklist", continuityService.releaseAttestationChecklist(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/supply/provenance/missing-alert")
    public Map<String, Object> missing(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("supplyProvenanceMissingAlert", continuityService.provenanceMissingAlert(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/supply/sigstore/offline-verify")
    public Map<String, Object> sigstore(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("supplySigstoreOfflineVerify", continuityService.sigstoreOfflineVerify(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/ops/supply-chain/board")
    public Map<String, Object> board(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("supplyChainContinuityBoard", boardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(String key, Map<String, Object> value) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(key, value);
        return out;
    }
}
