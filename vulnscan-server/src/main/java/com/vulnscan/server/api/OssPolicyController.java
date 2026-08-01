package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.ci.CodeScanningAlertService;
import com.vulnscan.engine.ci.GateSarifService;
import com.vulnscan.engine.ci.SarifCodeScanningService;
import com.vulnscan.engine.ci.GitlabVulnerabilityFindingService;
import com.vulnscan.engine.ci.SecretScanningAlertService;
import com.vulnscan.engine.ci.SecurityHotspotService;
import com.vulnscan.engine.ci.SonarIssueService;
import com.vulnscan.engine.fix.AutoRemediationService;
import com.vulnscan.engine.policy.OpaGateService;
import com.vulnscan.engine.policy.RulePackService;
import com.vulnscan.engine.service.ScanService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 36 — OSS policy & CI leadership: OPA/Rego gates, rule packs, auto Fix-PR plans.
 * Wave 52 — SARIF push to GitHub Code Scanning.
 * Wave 65 — Code Scanning alerts inbox.
 * Wave 69 — Secret Scanning alerts inbox.
 * Wave 70 — GitLab vulnerability findings inbox.
 * Wave 72 — Sonar Security Hotspots inbox.
 * Wave 74 — Sonar Issues inbox (bugs / vulns / smells).
 */
@RestController
@RequestMapping("/api/v1")
public class OssPolicyController {

    private final OpaGateService opaGateService;
    private final RulePackService rulePackService;
    private final AutoRemediationService autoRemediationService;
    private final ScanService scanService;
    private final GateSarifService gateSarifService;
    private final SarifCodeScanningService sarifCodeScanningService;
    private final CodeScanningAlertService codeScanningAlertService;
    private final SecretScanningAlertService secretScanningAlertService;
    private final GitlabVulnerabilityFindingService gitlabVulnerabilityFindingService;
    private final SecurityHotspotService securityHotspotService;
    private final SonarIssueService sonarIssueService;

    public OssPolicyController(OpaGateService opaGateService,
                               RulePackService rulePackService,
                               AutoRemediationService autoRemediationService,
                               ScanService scanService,
                               GateSarifService gateSarifService,
                               SarifCodeScanningService sarifCodeScanningService,
                               CodeScanningAlertService codeScanningAlertService,
                               SecretScanningAlertService secretScanningAlertService,
                               GitlabVulnerabilityFindingService gitlabVulnerabilityFindingService,
                               SecurityHotspotService securityHotspotService,
                               SonarIssueService sonarIssueService) {
        this.opaGateService = opaGateService;
        this.rulePackService = rulePackService;
        this.autoRemediationService = autoRemediationService;
        this.scanService = scanService;
        this.gateSarifService = gateSarifService;
        this.sarifCodeScanningService = sarifCodeScanningService;
        this.codeScanningAlertService = codeScanningAlertService;
        this.secretScanningAlertService = secretScanningAlertService;
        this.gitlabVulnerabilityFindingService = gitlabVulnerabilityFindingService;
        this.securityHotspotService = securityHotspotService;
        this.sonarIssueService = sonarIssueService;
    }

    @GetMapping("/policies/opa")
    public Map<String, Object> listOpaPolicies() {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("policies", opaGateService.listPolicies());
        out.put("cue", "OPA/Rego gates — release|strict|ci — see /policies/opa/gallery");
        return out;
    }

    @GetMapping("/policies/opa/gallery")
    public Map<String, Object> opaGallery() {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("packs", opaGateService.gallery());
        out.put("count", opaGateService.gallery().size());
        out.put("cue", "OPA pack gallery — Wave 44 CI leadership");
        return out;
    }

    @GetMapping("/scans/{id}/gate/sarif")
    public Map<String, Object> gateSarif(@PathVariable UUID id,
                                         @RequestParam(defaultValue = "release") String policy) {
        AuthContext.requireAtLeast(Role.VIEWER);
        scanService.get(id)
                .filter(j -> scanService.visibleToTenant(j, AuthContext.tenantId()))
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
        return gateSarifService.gateSarif(id, policy);
    }

    @GetMapping("/scans/{id}/gate/opa")
    public Map<String, Object> opaGate(@PathVariable UUID id,
                                       @RequestParam(defaultValue = "release") String policy) {
        AuthContext.requireAtLeast(Role.VIEWER);
        var job = scanService.get(id)
                .filter(j -> scanService.visibleToTenant(j, AuthContext.tenantId()))
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
        var findings = scanService.findings(job.getId());
        Map<String, Object> result = opaGateService.evaluate(findings, policy);
        Map<String, Object> out = new LinkedHashMap<>(result);
        out.put("scanId", id.toString());
        out.put("findingCount", findings.size());
        return out;
    }

    @PostMapping("/scans/{id}/gate/opa")
    public Map<String, Object> opaGatePost(@PathVariable UUID id,
                                           @RequestBody(required = false) Map<String, Object> body) {
        String policy = body == null || body.get("policy") == null
                ? "release" : String.valueOf(body.get("policy"));
        return opaGate(id, policy);
    }

    @GetMapping("/policies/rules")
    public Map<String, Object> listRules(@RequestParam(required = false) String family) {
        AuthContext.requireAtLeast(Role.VIEWER);
        if (family != null && !family.isBlank()) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("family", family);
            out.put("rules", rulePackService.listFamily(family));
            out.put("cue", "Wave 37 rule packs — loaded by builtins + custom upload");
            return out;
        }
        return rulePackService.listAll();
    }

    @PostMapping("/remediation/auto-prs")
    public Map<String, Object> autoPrs(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return autoRemediationService.planAutoPrs(body, AuthContext.subject());
    }

    /** Wave 52 — GitHub Code Scanning readiness (token + API cue). */
    @GetMapping("/ci/sarif/status")
    public Map<String, Object> sarifStatus() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sarifCodeScanningService.status();
    }

    @GetMapping("/scans/{id}/sarif/preview")
    public Map<String, Object> sarifPreview(@PathVariable UUID id,
                                            @RequestParam(defaultValue = "release") String policy) {
        AuthContext.requireAtLeast(Role.VIEWER);
        requireVisibleScan(id);
        return sarifCodeScanningService.preview(id, policy);
    }

    @GetMapping("/scans/{id}/sarif/bundle")
    public Map<String, Object> sarifBundle(@PathVariable UUID id,
                                           @RequestParam(defaultValue = "release") String policy) {
        AuthContext.requireAtLeast(Role.VIEWER);
        requireVisibleScan(id);
        return sarifCodeScanningService.bundle(id, policy);
    }

    @PostMapping("/scans/{id}/sarif/push")
    public Map<String, Object> sarifPush(@PathVariable UUID id,
                                         @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        requireVisibleScan(id);
        return sarifCodeScanningService.push(id, body, AuthContext.subject());
    }

    // --- Wave 65: GitHub Code Scanning alerts inbox ---

    @GetMapping("/ci/code-scanning/alerts")
    public Map<String, Object> listCodeScanningAlerts(@RequestParam(required = false) String state,
                                                      @RequestParam(required = false) String severity,
                                                      @RequestParam(required = false) String ownerRepo,
                                                      @RequestParam(required = false) String tool,
                                                      @RequestParam(required = false) String ruleId,
                                                      @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return codeScanningAlertService.list(state, severity, ownerRepo, tool, ruleId, limit);
    }

    @GetMapping("/ci/code-scanning/alerts/summary")
    public Map<String, Object> codeScanningAlertsSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return codeScanningAlertService.summary();
    }

    @GetMapping("/ci/code-scanning/alerts/{id}")
    public Map<String, Object> getCodeScanningAlert(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return codeScanningAlertService.get(id);
    }

    @PostMapping("/ci/code-scanning/alerts/sync")
    public Map<String, Object> syncCodeScanningAlerts(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return codeScanningAlertService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/ci/code-scanning/alerts/{id}/dismiss")
    public Map<String, Object> dismissCodeScanningAlert(@PathVariable UUID id,
                                                        @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return codeScanningAlertService.dismiss(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/ci/code-scanning/alerts/{id}/reopen")
    public Map<String, Object> reopenCodeScanningAlert(@PathVariable UUID id,
                                                       @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return codeScanningAlertService.reopen(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/ci/code-scanning/alerts/{id}/link-findings")
    public Map<String, Object> linkCodeScanningAlertFindings(@PathVariable UUID id,
                                                             @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return codeScanningAlertService.linkFindings(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    // --- Wave 69: GitHub Secret Scanning alerts inbox ---

    @GetMapping("/ci/secret-scanning/alerts")
    public Map<String, Object> listSecretScanningAlerts(@RequestParam(required = false) String state,
                                                        @RequestParam(required = false) String secretType,
                                                        @RequestParam(required = false) String validity,
                                                        @RequestParam(required = false) String ownerRepo,
                                                        @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return secretScanningAlertService.list(state, secretType, validity, ownerRepo, limit);
    }

    @GetMapping("/ci/secret-scanning/alerts/summary")
    public Map<String, Object> secretScanningAlertsSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return secretScanningAlertService.summary();
    }

    @PostMapping("/ci/secret-scanning/alerts/sync")
    public Map<String, Object> syncSecretScanningAlerts(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return secretScanningAlertService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/ci/secret-scanning/alerts/{id}")
    public Map<String, Object> getSecretScanningAlert(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return secretScanningAlertService.get(id);
    }

    @PostMapping("/ci/secret-scanning/alerts/{id}/resolve")
    public Map<String, Object> resolveSecretScanningAlert(@PathVariable UUID id,
                                                          @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return secretScanningAlertService.resolve(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/ci/secret-scanning/alerts/{id}/reopen")
    public Map<String, Object> reopenSecretScanningAlert(@PathVariable UUID id,
                                                         @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return secretScanningAlertService.reopen(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/ci/secret-scanning/alerts/{id}/link-findings")
    public Map<String, Object> linkSecretScanningAlertFindings(@PathVariable UUID id,
                                                               @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return secretScanningAlertService.linkFindings(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    // --- Wave 70: GitLab vulnerability findings inbox ---

    @GetMapping("/ci/gitlab/vulnerability-findings")
    public Map<String, Object> listGitlabVulnFindings(@RequestParam(required = false) String state,
                                                      @RequestParam(required = false) String severity,
                                                      @RequestParam(required = false) String reportType,
                                                      @RequestParam(required = false) String projectPath,
                                                      @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return gitlabVulnerabilityFindingService.list(state, severity, reportType, projectPath, limit);
    }

    @GetMapping("/ci/gitlab/vulnerability-findings/summary")
    public Map<String, Object> gitlabVulnFindingsSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return gitlabVulnerabilityFindingService.summary();
    }

    @PostMapping("/ci/gitlab/vulnerability-findings/sync")
    public Map<String, Object> syncGitlabVulnFindings(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return gitlabVulnerabilityFindingService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/ci/gitlab/vulnerability-findings/{id}")
    public Map<String, Object> getGitlabVulnFinding(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return gitlabVulnerabilityFindingService.get(id);
    }

    @PostMapping("/ci/gitlab/vulnerability-findings/{id}/dismiss")
    public Map<String, Object> dismissGitlabVulnFinding(@PathVariable UUID id,
                                                        @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return gitlabVulnerabilityFindingService.dismiss(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/ci/gitlab/vulnerability-findings/{id}/confirm")
    public Map<String, Object> confirmGitlabVulnFinding(@PathVariable UUID id,
                                                        @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return gitlabVulnerabilityFindingService.confirm(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/ci/gitlab/vulnerability-findings/{id}/resolve")
    public Map<String, Object> resolveGitlabVulnFinding(@PathVariable UUID id,
                                                        @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return gitlabVulnerabilityFindingService.resolve(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/ci/gitlab/vulnerability-findings/{id}/reopen")
    public Map<String, Object> reopenGitlabVulnFinding(@PathVariable UUID id,
                                                       @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return gitlabVulnerabilityFindingService.reopen(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/ci/gitlab/vulnerability-findings/{id}/link-findings")
    public Map<String, Object> linkGitlabVulnFindings(@PathVariable UUID id,
                                                      @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return gitlabVulnerabilityFindingService.linkFindings(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    // --- Wave 72: Sonar Security Hotspots inbox ---

    @GetMapping("/ci/security-hotspots")
    public Map<String, Object> listSecurityHotspots(@RequestParam(required = false) String status,
                                                    @RequestParam(required = false) String securityCategory,
                                                    @RequestParam(required = false) String probability,
                                                    @RequestParam(required = false) String projectKey,
                                                    @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return securityHotspotService.list(status, securityCategory, probability, projectKey, limit);
    }

    @GetMapping("/ci/security-hotspots/summary")
    public Map<String, Object> securityHotspotsSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return securityHotspotService.summary();
    }

    @PostMapping("/ci/security-hotspots/sync")
    public Map<String, Object> syncSecurityHotspots(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return securityHotspotService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/ci/security-hotspots/{id}")
    public Map<String, Object> getSecurityHotspot(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return securityHotspotService.get(id);
    }

    @PostMapping("/ci/security-hotspots/{id}/review")
    public Map<String, Object> reviewSecurityHotspot(@PathVariable UUID id,
                                                     @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return securityHotspotService.review(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/ci/security-hotspots/{id}/reopen")
    public Map<String, Object> reopenSecurityHotspot(@PathVariable UUID id,
                                                     @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return securityHotspotService.reopen(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/ci/security-hotspots/{id}/link-findings")
    public Map<String, Object> linkSecurityHotspotFindings(@PathVariable UUID id,
                                                           @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return securityHotspotService.linkFindings(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    // --- Wave 74: Sonar Issues inbox ---

    @GetMapping("/ci/sonar-issues")
    public Map<String, Object> listSonarIssues(@RequestParam(required = false) String status,
                                               @RequestParam(required = false) String issueType,
                                               @RequestParam(required = false) String severity,
                                               @RequestParam(required = false) String projectKey,
                                               @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sonarIssueService.list(status, issueType, severity, projectKey, limit);
    }

    @GetMapping("/ci/sonar-issues/summary")
    public Map<String, Object> sonarIssuesSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sonarIssueService.summary();
    }

    @PostMapping("/ci/sonar-issues/sync")
    public Map<String, Object> syncSonarIssues(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return sonarIssueService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/ci/sonar-issues/{id}")
    public Map<String, Object> getSonarIssue(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sonarIssueService.get(id);
    }

    @PostMapping("/ci/sonar-issues/{id}/confirm")
    public Map<String, Object> confirmSonarIssue(@PathVariable UUID id,
                                                 @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return sonarIssueService.confirm(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/ci/sonar-issues/{id}/resolve")
    public Map<String, Object> resolveSonarIssue(@PathVariable UUID id,
                                                 @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return sonarIssueService.resolve(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/ci/sonar-issues/{id}/reopen")
    public Map<String, Object> reopenSonarIssue(@PathVariable UUID id,
                                                @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return sonarIssueService.reopen(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/ci/sonar-issues/{id}/link-findings")
    public Map<String, Object> linkSonarIssueFindings(@PathVariable UUID id,
                                                      @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return sonarIssueService.linkFindings(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    private void requireVisibleScan(UUID id) {
        scanService.get(id)
                .filter(j -> scanService.visibleToTenant(j, AuthContext.tenantId()))
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
    }
}
