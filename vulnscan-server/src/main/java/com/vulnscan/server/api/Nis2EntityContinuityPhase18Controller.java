package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.Nis2EntityContinuityService;
import com.vulnscan.engine.ops.Nis2EntityContinuityEvidenceBoardService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 1318–1331 — NIS2 Entity Continuity Phase 18. */
@RestController
public class Nis2EntityContinuityPhase18Controller {

    private final Nis2EntityContinuityService continuityService;
    private final Nis2EntityContinuityEvidenceBoardService boardService;

    public Nis2EntityContinuityPhase18Controller(Nis2EntityContinuityService continuityService,
                                                 Nis2EntityContinuityEvidenceBoardService boardService) {
        this.continuityService = continuityService;
        this.boardService = boardService;
    }

    @PostMapping("/api/v1/compliance/nis2/entity/classifier-wizard")
    public Map<String, Object> classifier(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("nis2EntityClassifierWizard", continuityService.classifierWizard(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/nis2/entity/registry-locale-pack")
    public Map<String, Object> locale(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("nis2EntityRegistryLocalePack", continuityService.registryLocalePack(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/nis2/art21/maturity-scorecard")
    public Map<String, Object> maturity(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("nis2Art21MaturityScorecard", continuityService.art21MaturityScorecard(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/nis2/art23/sla-heatmaps")
    public Map<String, Object> art23(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("nis2Art23SlaHeatmaps", continuityService.art23SlaHeatmaps(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/nis2/authority/locale-templates")
    public Map<String, Object> authorityLocale(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("nis2AuthorityLocaleTemplates", continuityService.authorityLocaleTemplates(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/nis2/csirt/directory-import")
    public Map<String, Object> csirt(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("nis2CsirtDirectoryImport", continuityService.csirtDirectoryImport(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/nis2/entity/supply-chain-binder")
    public Map<String, Object> supply(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("nis2SupplyChainBinder", continuityService.supplyChainBinder(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/nis2/entity/cross-border-rollup")
    public Map<String, Object> crossBorder(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("nis2CrossBorderEntityRollup", continuityService.crossBorderRollup(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/nis2/mgmt/accountability-attest")
    public Map<String, Object> attest(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("nis2MgmtAccountabilityAttest", continuityService.mgmtAccountabilityAttest(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/ops/nis2-entity/board")
    public Map<String, Object> board(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("nis2EntityContinuityBoard", boardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(String key, Map<String, Object> value) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(key, value);
        return out;
    }
}
