package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.engagement.EngagementEndpointFindingService;
import com.vulnscan.engine.engagement.EngagementFindingsReportService;
import com.vulnscan.engine.engagement.EngagementNoteService;
import com.vulnscan.engine.engagement.EngagementService;
import com.vulnscan.engine.engagement.EngagementTestFindingService;
import com.vulnscan.engine.engagement.EngagementTreeService;
import com.vulnscan.engine.registry.HarborProductService;
import com.vulnscan.engine.registry.RegistryCveAllowlistService;
import com.vulnscan.engine.registry.RegistryProjectService;
import com.vulnscan.engine.registry.RegistryProjectWebhookService;
import com.vulnscan.engine.registry.RegistryVulnerabilityOpsService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 31 — OSS DevEx + Registry leadership: Harbor-lite projects + DD Test/Endpoint tree.
 * Wave 35 — Harbor product: robots, replication, GC control plane.
 * Wave 49 — registry vulnerability operations.
 * Wave 61 — Test↔Finding binding + engagement notes.
 * Wave 62 — Endpoint↔Finding binding + engagement findings report.
 * Wave 64 — Harbor CVE allowlist + project webhooks.
 */
@RestController
@RequestMapping("/api/v1")
public class OssDevexController {

    private final RegistryProjectService registryProjectService;
    private final RegistryVulnerabilityOpsService registryVulnerabilityOpsService;
    private final HarborProductService harborProductService;
    private final RegistryCveAllowlistService registryCveAllowlistService;
    private final RegistryProjectWebhookService registryProjectWebhookService;
    private final EngagementTreeService engagementTreeService;
    private final EngagementService engagementService;
    private final EngagementTestFindingService engagementTestFindingService;
    private final EngagementEndpointFindingService engagementEndpointFindingService;
    private final EngagementFindingsReportService engagementFindingsReportService;
    private final EngagementNoteService engagementNoteService;

    public OssDevexController(RegistryProjectService registryProjectService,
                              RegistryVulnerabilityOpsService registryVulnerabilityOpsService,
                              HarborProductService harborProductService,
                              RegistryCveAllowlistService registryCveAllowlistService,
                              RegistryProjectWebhookService registryProjectWebhookService,
                              EngagementTreeService engagementTreeService,
                              EngagementService engagementService,
                              EngagementTestFindingService engagementTestFindingService,
                              EngagementEndpointFindingService engagementEndpointFindingService,
                              EngagementFindingsReportService engagementFindingsReportService,
                              EngagementNoteService engagementNoteService) {
        this.registryProjectService = registryProjectService;
        this.registryVulnerabilityOpsService = registryVulnerabilityOpsService;
        this.harborProductService = harborProductService;
        this.registryCveAllowlistService = registryCveAllowlistService;
        this.registryProjectWebhookService = registryProjectWebhookService;
        this.engagementTreeService = engagementTreeService;
        this.engagementService = engagementService;
        this.engagementTestFindingService = engagementTestFindingService;
        this.engagementEndpointFindingService = engagementEndpointFindingService;
        this.engagementFindingsReportService = engagementFindingsReportService;
        this.engagementNoteService = engagementNoteService;
    }

    // --- Harbor-lite registry projects ---

    @GetMapping("/registries/projects")
    public List<Map<String, Object>> listProjects() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return registryProjectService.list(AuthContext.tenantId());
    }

    @PostMapping("/registries/projects")
    public Map<String, Object> createProject(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return registryProjectService.create(body, AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/registries/projects/{id}")
    public Map<String, Object> getProject(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return registryProjectService.get(id);
    }

    @PostMapping("/registries/projects/{id}/scan")
    public Map<String, Object> scanProject(@PathVariable UUID id, @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return registryProjectService.scan(id, body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/registries/projects/{id}/images")
    public Map<String, Object> projectImages(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projectId", id.toString());
        out.put("images", registryProjectService.images(id));
        out.put("cue", "Harbor-lite last-seen image/tag cache");
        return out;
    }

    @GetMapping("/registries/projects/{id}/vulnerabilities")
    public Map<String, Object> projectVulnerabilities(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return registryProjectService.vulnerabilities(id);
    }

    @GetMapping("/registries/projects/{id}/vulnerabilities/trend")
    public Map<String, Object> projectVulnerabilityTrend(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return registryProjectService.vulnerabilityTrend(id);
    }

    // --- Wave 49 registry vulnerability ops ---

    @GetMapping("/registries/vulnerabilities/overview")
    public Map<String, Object> registryVulnOverview() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return registryVulnerabilityOpsService.overview(AuthContext.tenantId());
    }

    @GetMapping("/registries/projects/{id}/vulnerabilities/metrics")
    public Map<String, Object> projectVulnMetrics(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return registryVulnerabilityOpsService.metrics(id);
    }

    @GetMapping("/registries/projects/{id}/vulnerabilities/by-image")
    public Map<String, Object> projectVulnByImage(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return registryVulnerabilityOpsService.byImage(id);
    }

    @GetMapping("/registries/projects/{id}/vulnerabilities/delta")
    public Map<String, Object> projectVulnDelta(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return registryVulnerabilityOpsService.delta(id);
    }

    @GetMapping("/registries/projects/{id}/vulnerabilities/export")
    public ResponseEntity<String> projectVulnExport(@PathVariable UUID id,
                                                    @RequestParam(defaultValue = "csv") String format,
                                                    @RequestParam(defaultValue = "500") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        if (!"csv".equalsIgnoreCase(format)) {
            throw new IllegalArgumentException("format must be csv");
        }
        String csv = registryVulnerabilityOpsService.exportCsv(id, limit);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"registry-" + id + "-vulns.csv\"")
                .contentType(new MediaType("text", "csv"))
                .body(csv);
    }

    // --- Wave 35 Harbor product ---

    @GetMapping("/registries/product")
    public Map<String, Object> harborProduct() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return harborProductService.productStatus();
    }

    @GetMapping("/registries/projects/{id}/robots")
    public List<Map<String, Object>> listRobots(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return harborProductService.listRobots(id);
    }

    @PostMapping("/registries/projects/{id}/robots")
    public Map<String, Object> createRobot(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return harborProductService.createRobot(id, body, AuthContext.subject());
    }

    @DeleteMapping("/registries/robots/{robotId}")
    public Map<String, Object> revokeRobot(@PathVariable UUID robotId) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return harborProductService.revokeRobot(robotId, AuthContext.subject());
    }

    @GetMapping("/registries/projects/{id}/replication")
    public List<Map<String, Object>> listReplication(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return harborProductService.listReplication(id);
    }

    @PostMapping("/registries/projects/{id}/replication")
    public Map<String, Object> createReplication(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return harborProductService.createReplication(id, body, AuthContext.subject());
    }

    @PostMapping("/registries/replication/{policyId}/run")
    public Map<String, Object> runReplication(@PathVariable UUID policyId) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return harborProductService.runReplication(policyId, AuthContext.subject());
    }

    @GetMapping("/registries/projects/{id}/gc")
    public List<Map<String, Object>> listGc(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return harborProductService.listGc(id);
    }

    @PostMapping("/registries/projects/{id}/gc")
    public Map<String, Object> runGc(@PathVariable UUID id, @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return harborProductService.runGc(id, body == null ? Map.of() : body, AuthContext.subject());
    }

    // --- Wave 64: Harbor CVE allowlist + project webhooks ---

    @GetMapping("/registries/projects/{id}/cve-allowlist")
    public Map<String, Object> getCveAllowlist(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return registryCveAllowlistService.getAllowlist(id);
    }

    @PutMapping("/registries/projects/{id}/cve-allowlist")
    public Map<String, Object> putCveAllowlist(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return registryCveAllowlistService.putAllowlist(id, body, AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/registries/projects/{id}/cve-allowlist/items")
    public Map<String, Object> addCveAllowlistItem(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return registryCveAllowlistService.addItem(id, body, AuthContext.subject(), AuthContext.tenantId());
    }

    @DeleteMapping("/registries/projects/{id}/cve-allowlist/items/{itemId}")
    public Map<String, Object> deleteCveAllowlistItem(@PathVariable UUID id, @PathVariable UUID itemId) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return registryCveAllowlistService.deleteItem(id, itemId, AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/registries/projects/{id}/cve-allowlist/preview")
    public Map<String, Object> previewCveAllowlist(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return registryCveAllowlistService.preview(id);
    }

    @GetMapping("/registries/projects/{id}/webhooks")
    public Map<String, Object> listProjectWebhooks(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return registryProjectWebhookService.list(id);
    }

    @PostMapping("/registries/projects/{id}/webhooks")
    public Map<String, Object> createProjectWebhook(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return registryProjectWebhookService.create(id, body, AuthContext.subject(), AuthContext.tenantId());
    }

    @GetMapping("/registries/projects/{id}/webhooks/{webhookId}")
    public Map<String, Object> getProjectWebhook(@PathVariable UUID id, @PathVariable UUID webhookId) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return registryProjectWebhookService.get(id, webhookId);
    }

    @PutMapping("/registries/projects/{id}/webhooks/{webhookId}")
    public Map<String, Object> updateProjectWebhook(@PathVariable UUID id,
                                                    @PathVariable UUID webhookId,
                                                    @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return registryProjectWebhookService.update(id, webhookId, body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @DeleteMapping("/registries/projects/{id}/webhooks/{webhookId}")
    public Map<String, Object> deleteProjectWebhook(@PathVariable UUID id, @PathVariable UUID webhookId) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return registryProjectWebhookService.delete(id, webhookId, AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/registries/projects/{id}/webhooks/{webhookId}/test")
    public Map<String, Object> testProjectWebhook(@PathVariable UUID id,
                                                  @PathVariable UUID webhookId,
                                                  @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return registryProjectWebhookService.test(id, webhookId, body == null ? Map.of() : body);
    }

    @PostMapping("/registries/projects/{id}/webhooks/notify")
    public Map<String, Object> notifyProjectWebhooks(@PathVariable UUID id,
                                                     @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return registryProjectWebhookService.notifyScan(id, body == null ? Map.of() : body);
    }

    // --- DefectDojo Test / Endpoint lite ---

    @GetMapping("/engagements/{id}/tree")
    public Map<String, Object> engagementTree(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        // Ensure engagement exists via Wave 30 service too (consistent 404 message)
        engagementService.get(id);
        return engagementTreeService.tree(id);
    }

    @GetMapping("/engagements/{id}/tests")
    public List<Map<String, Object>> listTests(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return engagementTreeService.listTests(id);
    }

    @PostMapping("/engagements/{id}/tests")
    public Map<String, Object> addTest(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementTreeService.addTest(id, body, AuthContext.subject());
    }

    // --- Wave 61: Test↔Finding + Notes ---

    @GetMapping("/engagements/{id}/tests/{testId}/findings")
    public Map<String, Object> listTestFindings(@PathVariable UUID id,
                                                @PathVariable UUID testId,
                                                @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return engagementTestFindingService.list(id, testId, limit);
    }

    @PostMapping("/engagements/{id}/tests/{testId}/findings")
    public Map<String, Object> bindTestFindings(@PathVariable UUID id,
                                                @PathVariable UUID testId,
                                                @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementTestFindingService.bind(id, testId, body, AuthContext.subject());
    }

    @DeleteMapping("/engagements/{id}/tests/{testId}/findings/{findingId}")
    public Map<String, Object> unbindTestFinding(@PathVariable UUID id,
                                                 @PathVariable UUID testId,
                                                 @PathVariable UUID findingId) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementTestFindingService.unbind(id, testId, findingId, AuthContext.subject());
    }

    @PostMapping("/engagements/{id}/tests/{testId}/import-from-scan")
    public Map<String, Object> importTestFromScan(@PathVariable UUID id,
                                                  @PathVariable UUID testId,
                                                  @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementTestFindingService.importFromScan(id, testId,
                body == null ? Map.of() : body, AuthContext.subject());
    }

    @GetMapping("/engagements/{id}/notes")
    public Map<String, Object> listNotes(@PathVariable UUID id,
                                         @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return engagementNoteService.list(id, limit);
    }

    @PostMapping("/engagements/{id}/notes")
    public Map<String, Object> addNote(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementNoteService.add(id, body, AuthContext.subject(), AuthContext.tenantId());
    }

    @GetMapping("/engagements/{id}/endpoints")
    public List<Map<String, Object>> listEndpoints(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return engagementTreeService.listEndpoints(id);
    }

    @PostMapping("/engagements/{id}/endpoints")
    public Map<String, Object> addEndpoint(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementTreeService.addEndpoint(id, body, AuthContext.subject());
    }

    @PostMapping("/engagements/{id}/endpoints/derive")
    public Map<String, Object> deriveEndpoints(@PathVariable UUID id,
                                               @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementTreeService.deriveEndpoints(id, body == null ? Map.of() : body, AuthContext.subject());
    }

    // --- Wave 62: Endpoint↔Finding + findings report ---

    @GetMapping("/engagements/{id}/endpoints/{endpointId}/findings")
    public Map<String, Object> listEndpointFindings(@PathVariable UUID id,
                                                    @PathVariable UUID endpointId,
                                                    @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return engagementEndpointFindingService.list(id, endpointId, limit);
    }

    @PostMapping("/engagements/{id}/endpoints/{endpointId}/findings")
    public Map<String, Object> bindEndpointFindings(@PathVariable UUID id,
                                                    @PathVariable UUID endpointId,
                                                    @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementEndpointFindingService.bind(id, endpointId, body, AuthContext.subject());
    }

    @DeleteMapping("/engagements/{id}/endpoints/{endpointId}/findings/{findingId}")
    public Map<String, Object> unbindEndpointFinding(@PathVariable UUID id,
                                                     @PathVariable UUID endpointId,
                                                     @PathVariable UUID findingId) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementEndpointFindingService.unbind(id, endpointId, findingId, AuthContext.subject());
    }

    @PostMapping("/engagements/{id}/endpoints/{endpointId}/bind-from-scan")
    public Map<String, Object> bindEndpointFromScan(@PathVariable UUID id,
                                                    @PathVariable UUID endpointId,
                                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return engagementEndpointFindingService.bindFromScan(id, endpointId,
                body == null ? Map.of() : body, AuthContext.subject());
    }

    @GetMapping("/engagements/{id}/findings/report")
    public Object engagementFindingsReport(@PathVariable UUID id,
                                           @RequestParam(defaultValue = "json") String format) {
        AuthContext.requireAtLeast(Role.VIEWER);
        if ("csv".equalsIgnoreCase(format)) {
            String csv = engagementFindingsReportService.reportCsv(id);
            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION,
                            "attachment; filename=\"engagement-" + id + "-findings.csv\"")
                    .contentType(new MediaType("text", "csv"))
                    .body(csv);
        }
        return engagementFindingsReportService.reportJson(id);
    }
}
