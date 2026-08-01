package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.cnapp.BoardDigestService;
import com.vulnscan.engine.cnapp.CnappQueryLimits;
import com.vulnscan.engine.cnapp.DetectRemediationService;
import com.vulnscan.engine.compliance.ComplianceDriftDeltaService;
import com.vulnscan.engine.runtime.RuntimeCorrelationService;
import com.vulnscan.engine.sla.SlaBurndownService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.UUID;

/**
 * Waves 11–13 — remediation ops (campaign→ticket), runtime correlation, board/SLA/compliance drift.
 * Patterns inspired by DefectDojo engagements→Jira, Falco/Wazuh MITRE tagging, DefectDojo SLA charts.
 */
@RestController
@RequestMapping("/api/v1/cnapp")
public class CnappWave11to13Controller {

    private final DetectRemediationService detectRemediationService;
    private final RuntimeCorrelationService runtimeCorrelationService;
    private final BoardDigestService boardDigestService;
    private final SlaBurndownService slaBurndownService;
    private final ComplianceDriftDeltaService complianceDriftDeltaService;

    public CnappWave11to13Controller(DetectRemediationService detectRemediationService,
                                     RuntimeCorrelationService runtimeCorrelationService,
                                     BoardDigestService boardDigestService,
                                     SlaBurndownService slaBurndownService,
                                     ComplianceDriftDeltaService complianceDriftDeltaService) {
        this.detectRemediationService = detectRemediationService;
        this.runtimeCorrelationService = runtimeCorrelationService;
        this.boardDigestService = boardDigestService;
        this.slaBurndownService = slaBurndownService;
        this.complianceDriftDeltaService = complianceDriftDeltaService;
    }

    // ---- Wave 11 ----

    @GetMapping("/detect/campaigns/{id}")
    public Map<String, Object> getCampaign(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return detectRemediationService.getCampaign(id, AuthContext.tenantId());
    }

    @PostMapping("/detect/campaigns/{id}/ticket")
    public Map<String, Object> ticketCampaign(@PathVariable UUID id,
                                              @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return detectRemediationService.ticketCampaign(id, body == null ? Map.of() : body, AuthContext.tenantId());
    }

    // ---- Wave 12 ----

    @GetMapping("/runtime/path-joins")
    public Map<String, Object> runtimePathJoins(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return runtimeCorrelationService.pathJoins(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/runtime/mitre")
    public Map<String, Object> runtimeMitre(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return runtimeCorrelationService.mitreTags(CnappQueryLimits.clamp(limit));
    }

    @GetMapping("/runtime/osquery-public-toxic")
    public Map<String, Object> osqueryPublicToxic(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return runtimeCorrelationService.osqueryPublicToxic(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    // ---- Wave 13 ----

    @GetMapping("/board/digest")
    public Map<String, Object> boardDigest() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return boardDigestService.boardJson(AuthContext.tenantId());
    }

    @GetMapping(value = "/board/digest.html", produces = "text/html")
    public ResponseEntity<byte[]> boardDigestHtml() {
        AuthContext.requireAtLeast(Role.VIEWER);
        byte[] html = boardDigestService.boardHtml(AuthContext.tenantId());
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "inline; filename=\"vulnscan-board-digest.html\"")
                .contentType(new org.springframework.http.MediaType("text", "html", java.nio.charset.StandardCharsets.UTF_8))
                .body(html);
    }

    @GetMapping(value = "/board/digest.pdf", produces = "application/pdf")
    public ResponseEntity<byte[]> boardDigestPdf() {
        AuthContext.requireAtLeast(Role.VIEWER);
        byte[] pdf = boardDigestService.boardPdf(AuthContext.tenantId());
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "inline; filename=\"vulnscan-board-digest.pdf\"")
                .contentType(org.springframework.http.MediaType.APPLICATION_PDF)
                .body(pdf);
    }

    @GetMapping("/sla/burndown")
    public Map<String, Object> slaBurndown(@RequestParam(defaultValue = "30") int days) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return slaBurndownService.burndown(days);
    }

    @PostMapping("/compliance/drift-deltas")
    public Map<String, Object> complianceDriftDeltas() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return complianceDriftDeltaService.captureAndDiff(AuthContext.tenantId());
    }

    @GetMapping("/compliance/drift-history")
    public Map<String, Object> complianceDriftHistory(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return complianceDriftDeltaService.history(limit);
    }
}
