package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.SovereignContinuityService;
import com.vulnscan.engine.ops.SovereignContinuityEvidenceBoardService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 1346–1359 — Sovereign Continuity Phase 20. */
@RestController
public class SovereignContinuityPhase20Controller {

    private final SovereignContinuityService continuityService;
    private final SovereignContinuityEvidenceBoardService boardService;

    public SovereignContinuityPhase20Controller(SovereignContinuityService continuityService,
                                                SovereignContinuityEvidenceBoardService boardService) {
        this.continuityService = continuityService;
        this.boardService = boardService;
    }

    @PostMapping("/api/v1/compliance/sovereign/residency/policy-dsl")
    public Map<String, Object> residency(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("sovereignResidencyPolicyDsl", continuityService.residencyPolicyDsl(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sovereign/tia/wizard")
    public Map<String, Object> tia(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("sovereignTransferImpactWizard", continuityService.transferImpactWizard(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sovereign/schrems/checklist")
    public Map<String, Object> schrems(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("sovereignSchremsChecklist", continuityService.schremsChecklist(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sovereign/storage/locality-probe")
    public Map<String, Object> locality(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("sovereignStorageLocalityProbe", continuityService.storageLocalityProbe(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sovereign/backup/region-attestation")
    public Map<String, Object> backup(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("sovereignBackupRegionAttestation", continuityService.backupRegionAttestation(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sovereign/airgap/usb-manifest")
    public Map<String, Object> usb(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("sovereignAirGapUsbManifest", continuityService.airGapUsbManifest(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sovereign/offline/cve-freshness")
    public Map<String, Object> cve(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("sovereignOfflineCveFreshness", continuityService.offlineCveFreshness(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sovereign/offline/osv-checksum")
    public Map<String, Object> osv(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("sovereignOfflineOsvChecksum", continuityService.offlineOsvChecksum(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sovereign/cmk/rotate-cues")
    public Map<String, Object> cmk(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("sovereignCmkRotateCues", continuityService.cmkRotateCues(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sovereign/egress/allowlist-auditor")
    public Map<String, Object> egress(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("sovereignEgressAllowlistAuditor", continuityService.egressAllowlistAuditor(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/sovereign/mode/kill-switch")
    public Map<String, Object> killSwitch(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return wrap("sovereignModeKillSwitch", continuityService.sovereignKillSwitch(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/ops/sovereign/board")
    public Map<String, Object> board(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("sovereignContinuityBoard", boardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(String key, Map<String, Object> value) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(key, value);
        return out;
    }
}
