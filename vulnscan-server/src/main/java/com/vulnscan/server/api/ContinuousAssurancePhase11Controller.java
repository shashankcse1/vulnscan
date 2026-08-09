package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.ArticleCounselBridgeService;
import com.vulnscan.engine.compliance.AuditorHandoffEnrichService;
import com.vulnscan.engine.compliance.AuthorityHandoffPackService;
import com.vulnscan.engine.compliance.ContinuousAssurancePulseService;
import com.vulnscan.engine.compliance.CounselHandoffPackService;
import com.vulnscan.engine.compliance.EuSlaAssuranceBoardService;
import com.vulnscan.engine.compliance.GoldenPathAssuranceService;
import com.vulnscan.engine.compliance.ManufacturerContinuousPortalService;
import com.vulnscan.engine.compliance.QesHandoffDeepenService;
import com.vulnscan.engine.compliance.ReadinessTrendAssuranceService;
import com.vulnscan.engine.ops.CapsuleHandoffVerifyService;
import com.vulnscan.engine.ops.ContinuousAssuranceEvidenceBoardService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 490–503 — EU Continuous Assurance & Counsel Handoff Phase 11. */
@RestController
public class ContinuousAssurancePhase11Controller {

    private final ContinuousAssurancePulseService continuousAssurancePulseService;
    private final EuSlaAssuranceBoardService euSlaAssuranceBoardService;
    private final CounselHandoffPackService counselHandoffPackService;
    private final QesHandoffDeepenService qesHandoffDeepenService;
    private final AuthorityHandoffPackService authorityHandoffPackService;
    private final AuditorHandoffEnrichService auditorHandoffEnrichService;
    private final ReadinessTrendAssuranceService readinessTrendAssuranceService;
    private final ManufacturerContinuousPortalService manufacturerContinuousPortalService;
    private final ArticleCounselBridgeService articleCounselBridgeService;
    private final GoldenPathAssuranceService goldenPathAssuranceService;
    private final CapsuleHandoffVerifyService capsuleHandoffVerifyService;
    private final ContinuousAssuranceEvidenceBoardService continuousAssuranceEvidenceBoardService;

    public ContinuousAssurancePhase11Controller(
            ContinuousAssurancePulseService continuousAssurancePulseService,
            EuSlaAssuranceBoardService euSlaAssuranceBoardService,
            CounselHandoffPackService counselHandoffPackService,
            QesHandoffDeepenService qesHandoffDeepenService,
            AuthorityHandoffPackService authorityHandoffPackService,
            AuditorHandoffEnrichService auditorHandoffEnrichService,
            ReadinessTrendAssuranceService readinessTrendAssuranceService,
            ManufacturerContinuousPortalService manufacturerContinuousPortalService,
            ArticleCounselBridgeService articleCounselBridgeService,
            GoldenPathAssuranceService goldenPathAssuranceService,
            CapsuleHandoffVerifyService capsuleHandoffVerifyService,
            ContinuousAssuranceEvidenceBoardService continuousAssuranceEvidenceBoardService) {
        this.continuousAssurancePulseService = continuousAssurancePulseService;
        this.euSlaAssuranceBoardService = euSlaAssuranceBoardService;
        this.counselHandoffPackService = counselHandoffPackService;
        this.qesHandoffDeepenService = qesHandoffDeepenService;
        this.authorityHandoffPackService = authorityHandoffPackService;
        this.auditorHandoffEnrichService = auditorHandoffEnrichService;
        this.readinessTrendAssuranceService = readinessTrendAssuranceService;
        this.manufacturerContinuousPortalService = manufacturerContinuousPortalService;
        this.articleCounselBridgeService = articleCounselBridgeService;
        this.goldenPathAssuranceService = goldenPathAssuranceService;
        this.capsuleHandoffVerifyService = capsuleHandoffVerifyService;
        this.continuousAssuranceEvidenceBoardService = continuousAssuranceEvidenceBoardService;
    }

    @PostMapping("/api/v1/compliance/eu/continuous/assurance-pulse")
    public Map<String, Object> pulse(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("continuousAssurancePulse", continuousAssurancePulseService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/sla/assurance-board")
    public Map<String, Object> slaBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euSlaAssuranceBoard", euSlaAssuranceBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/counsel/handoff-pack")
    public Map<String, Object> counselHandoff(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("counselHandoffPack", counselHandoffPackService.generate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/qes/handoff-deepen")
    public Map<String, Object> qesHandoff(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("qesHandoffDeepen", qesHandoffDeepenService.deepen(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/nis2/authority/handoff-pack")
    public Map<String, Object> authorityHandoff(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("authorityHandoffPack", authorityHandoffPackService.generate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/auditor/handoff-enrich")
    public Map<String, Object> auditorHandoff(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("auditorHandoffEnrich", auditorHandoffEnrichService.enrich(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/trends/assurance")
    public Map<String, Object> trendAssurance(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("readinessTrendAssurance", readinessTrendAssuranceService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/portal/continuous-cue")
    public Map<String, Object> portalContinuous(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("manufacturerContinuousPortal", manufacturerContinuousPortalService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/articles/counsel-bridge")
    public Map<String, Object> articleCounsel(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("articleCounselBridge", articleCounselBridgeService.bridge(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/golden-path/assurance")
    public Map<String, Object> goldenPath(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("goldenPathAssurance", goldenPathAssuranceService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/capsules/handoff-verify")
    public Map<String, Object> capsuleHandoff(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("capsuleHandoffVerify", capsuleHandoffVerifyService.verify(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/continuous-assurance/board")
    public Map<String, Object> assuranceBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("continuousAssuranceBoard", continuousAssuranceEvidenceBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
