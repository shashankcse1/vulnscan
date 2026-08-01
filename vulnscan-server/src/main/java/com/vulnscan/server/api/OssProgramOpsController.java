package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.fix.ContinuousAutoPrService;
import com.vulnscan.engine.fix.FixPrLifecycleService;
import com.vulnscan.engine.fix.MultiOrgAutoPrService;
import com.vulnscan.engine.fix.SecurityAlertService;
import com.vulnscan.engine.license.LicenseInventoryService;
import com.vulnscan.engine.notify.ContinuousDigestService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 39 — program ops: scheduled auto-PRs, license inventory, digest scheduler status.
 * Wave 54 — multi-repo auto-PR targets.
 * Wave 60 — Fix-PR lifecycle (persisted runs/PRs, sync, close-findings).
 * Wave 63 — Dependabot security-alerts inbox.
 * Wave 78 — Dependabot multi-org lite.
 */
@RestController
@RequestMapping("/api/v1")
public class OssProgramOpsController {

    private final ContinuousAutoPrService continuousAutoPrService;
    private final FixPrLifecycleService fixPrLifecycleService;
    private final SecurityAlertService securityAlertService;
    private final MultiOrgAutoPrService multiOrgAutoPrService;
    private final ContinuousDigestService continuousDigestService;
    private final LicenseInventoryService licenseInventoryService;

    public OssProgramOpsController(ContinuousAutoPrService continuousAutoPrService,
                                   FixPrLifecycleService fixPrLifecycleService,
                                   SecurityAlertService securityAlertService,
                                   MultiOrgAutoPrService multiOrgAutoPrService,
                                   ContinuousDigestService continuousDigestService,
                                   LicenseInventoryService licenseInventoryService) {
        this.continuousAutoPrService = continuousAutoPrService;
        this.fixPrLifecycleService = fixPrLifecycleService;
        this.securityAlertService = securityAlertService;
        this.multiOrgAutoPrService = multiOrgAutoPrService;
        this.continuousDigestService = continuousDigestService;
        this.licenseInventoryService = licenseInventoryService;
    }

    @GetMapping("/remediation/auto-prs/config")
    public Map<String, Object> getAutoPrConfig() {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>(continuousAutoPrService.getConfig(AuthContext.tenantId()));
        out.put("cue", "Dependabot-style schedule — PUT to enable; set VULNSCAN_CONTINUOUS_AUTO_PRS=true");
        return out;
    }

    @PutMapping("/remediation/auto-prs/config")
    public Map<String, Object> putAutoPrConfig(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return continuousAutoPrService.putConfig(body, AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/remediation/auto-prs/status")
    public Map<String, Object> autoPrStatus() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return continuousAutoPrService.status();
    }

    @PostMapping("/remediation/auto-prs/run")
    public Map<String, Object> autoPrRun() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return continuousAutoPrService.runOnce(AuthContext.tenantId());
    }

    /** Wave 46 — Dependabot grouped-PR preview (deterministic candidates + gate). */
    @PostMapping("/remediation/auto-prs/preview")
    public Map<String, Object> autoPrPreview(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return continuousAutoPrService.preview(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    /** Wave 46/60 — recent scheduled auto-PR tick outcomes (DB-backed when available). */
    @GetMapping("/remediation/auto-prs/history")
    public Map<String, Object> autoPrHistory(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return continuousAutoPrService.history(limit);
    }

    // --- Wave 60: Fix-PR lifecycle ---

    @GetMapping("/remediation/auto-prs/runs")
    public Map<String, Object> autoPrRuns(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return fixPrLifecycleService.listRuns(limit);
    }

    @GetMapping("/remediation/auto-prs/runs/{id}")
    public Map<String, Object> autoPrRunDetail(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return fixPrLifecycleService.getRun(id);
    }

    @GetMapping("/remediation/auto-prs/prs")
    public Map<String, Object> autoPrPrs(@RequestParam(required = false) String state,
                                         @RequestParam(required = false) String ownerRepo,
                                         @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return fixPrLifecycleService.listPrs(state, ownerRepo, limit);
    }

    @GetMapping("/remediation/auto-prs/prs/{id}")
    public Map<String, Object> autoPrPrDetail(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return fixPrLifecycleService.getPr(id);
    }

    @PostMapping("/remediation/auto-prs/prs")
    public Map<String, Object> registerAutoPr(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return fixPrLifecycleService.register(body, AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/remediation/auto-prs/lifecycle")
    public Map<String, Object> autoPrLifecycleSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return fixPrLifecycleService.summary();
    }

    @PostMapping("/remediation/auto-prs/sync")
    public Map<String, Object> syncAutoPrs(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return fixPrLifecycleService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/remediation/auto-prs/prs/{id}/close-findings")
    public Map<String, Object> closeFindingsFromPr(@PathVariable UUID id,
                                                   @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return fixPrLifecycleService.closeFindings(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    /** Wave 54 — Dependabot multi-repo targets. */
    @GetMapping("/remediation/auto-prs/repos")
    public Map<String, Object> autoPrRepos() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return continuousAutoPrService.listRepos(AuthContext.tenantId());
    }

    @PutMapping("/remediation/auto-prs/repos")
    public Map<String, Object> putAutoPrRepos(@RequestBody(required = false) Object body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Object raw = body;
        if (body instanceof Map<?, ?> m && m.containsKey("repos")) {
            raw = m.get("repos");
        }
        return continuousAutoPrService.putRepos(raw, AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/remediation/auto-prs/repos")
    public Map<String, Object> addAutoPrRepo(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return continuousAutoPrService.addRepo(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @DeleteMapping("/remediation/auto-prs/repos")
    public Map<String, Object> removeAutoPrRepo(@RequestParam String ownerRepo) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return continuousAutoPrService.removeRepo(ownerRepo, AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/remediation/auto-prs/repos/discover")
    public Map<String, Object> discoverAutoPrRepos(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return continuousAutoPrService.discoverRepos(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/remediation/auto-prs/preview-multi")
    public Map<String, Object> autoPrPreviewMulti(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return continuousAutoPrService.previewMulti(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    /** Wave 78 — Dependabot multi-org catalog / preview. */
    @GetMapping("/remediation/auto-prs/orgs")
    public Map<String, Object> autoPrOrgs() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return multiOrgAutoPrService.listOrgs(AuthContext.tenantId());
    }

    @PutMapping("/remediation/auto-prs/orgs")
    public Map<String, Object> putAutoPrOrgs(@RequestBody(required = false) Object body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Object raw = body;
        if (body instanceof Map<?, ?> m && m.containsKey("orgs")) {
            raw = m.get("orgs");
        }
        return multiOrgAutoPrService.putOrgs(raw, AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/remediation/auto-prs/orgs")
    public Map<String, Object> addAutoPrOrg(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return multiOrgAutoPrService.addOrg(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @DeleteMapping("/remediation/auto-prs/orgs")
    public Map<String, Object> removeAutoPrOrg(@RequestParam String orgLogin) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return multiOrgAutoPrService.removeOrg(orgLogin, AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/remediation/auto-prs/orgs/sync")
    public Map<String, Object> syncAutoPrOrgs(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return multiOrgAutoPrService.syncOrgs(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/remediation/auto-prs/preview-by-org")
    public Map<String, Object> autoPrPreviewByOrg(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return multiOrgAutoPrService.previewByOrg(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    // --- Wave 63: Dependabot security-alerts inbox ---

    @GetMapping("/remediation/security-alerts")
    public Map<String, Object> listSecurityAlerts(@RequestParam(required = false) String state,
                                                  @RequestParam(required = false) String severity,
                                                  @RequestParam(required = false) String ownerRepo,
                                                  @RequestParam(required = false) String ecosystem,
                                                  @RequestParam(required = false) String org,
                                                  @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return securityAlertService.list(state, severity, ownerRepo, ecosystem, org, limit);
    }

    @GetMapping("/remediation/security-alerts/summary")
    public Map<String, Object> securityAlertsSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return securityAlertService.summary();
    }

    @GetMapping("/remediation/security-alerts/{id}")
    public Map<String, Object> getSecurityAlert(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return securityAlertService.get(id);
    }

    @PostMapping("/remediation/security-alerts/sync")
    public Map<String, Object> syncSecurityAlerts(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return securityAlertService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/remediation/security-alerts/{id}/dismiss")
    public Map<String, Object> dismissSecurityAlert(@PathVariable UUID id,
                                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return securityAlertService.dismiss(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/remediation/security-alerts/{id}/reopen")
    public Map<String, Object> reopenSecurityAlert(@PathVariable UUID id,
                                                   @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return securityAlertService.reopen(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/remediation/security-alerts/{id}/link-findings")
    public Map<String, Object> linkSecurityAlertFindings(@PathVariable UUID id,
                                                         @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return securityAlertService.linkFindings(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @GetMapping("/licenses")
    public Map<String, Object> licenses(@RequestParam(required = false) String root) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Path path = root == null || root.isBlank() ? null : Path.of(root);
        return licenseInventoryService.inventory(AuthContext.tenantId(), path);
    }

    @GetMapping("/digests/status")
    public Map<String, Object> digestStatus() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return continuousDigestService.status();
    }

    @PostMapping("/digests/run-scheduled")
    public Map<String, Object> digestRun(@RequestParam(defaultValue = "daily") String kind) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return continuousDigestService.runKind(kind);
    }
}
