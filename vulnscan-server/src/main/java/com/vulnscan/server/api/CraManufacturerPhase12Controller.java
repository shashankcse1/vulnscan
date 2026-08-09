package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CraArt11ObligationCalendarService;
import com.vulnscan.engine.compliance.CraArt13ChecklistService;
import com.vulnscan.engine.compliance.CraArt14UpdatePublishService;
import com.vulnscan.engine.compliance.CraArt21PolicyTemplateService;
import com.vulnscan.engine.compliance.CraCvdEmbargoTimerService;
import com.vulnscan.engine.compliance.CraCvdIntakeSlaService;
import com.vulnscan.engine.compliance.CraDocLocaleShellService;
import com.vulnscan.engine.compliance.CraDocRevisionDiffService;
import com.vulnscan.engine.compliance.CraManufacturerRaciService;
import com.vulnscan.engine.compliance.CraProductClassTaxonomyService;
import com.vulnscan.engine.compliance.CraSupportPeriodCountdownService;
import com.vulnscan.engine.ops.CraManufacturerEvidenceBoardService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 504–517 — CRA Manufacturer Continuity Phase 12 (E0001–E0015 niche pack). */
@RestController
public class CraManufacturerPhase12Controller {

    private final CraArt13ChecklistService craArt13ChecklistService;
    private final CraArt11ObligationCalendarService craArt11ObligationCalendarService;
    private final CraSupportPeriodCountdownService craSupportPeriodCountdownService;
    private final CraProductClassTaxonomyService craProductClassTaxonomyService;
    private final CraDocLocaleShellService craDocLocaleShellService;
    private final CraDocRevisionDiffService craDocRevisionDiffService;
    private final CraCvdIntakeSlaService craCvdIntakeSlaService;
    private final CraCvdEmbargoTimerService craCvdEmbargoTimerService;
    private final CraArt14UpdatePublishService craArt14UpdatePublishService;
    private final CraArt21PolicyTemplateService craArt21PolicyTemplateService;
    private final CraManufacturerRaciService craManufacturerRaciService;
    private final CraManufacturerEvidenceBoardService craManufacturerEvidenceBoardService;

    public CraManufacturerPhase12Controller(
            CraArt13ChecklistService craArt13ChecklistService,
            CraArt11ObligationCalendarService craArt11ObligationCalendarService,
            CraSupportPeriodCountdownService craSupportPeriodCountdownService,
            CraProductClassTaxonomyService craProductClassTaxonomyService,
            CraDocLocaleShellService craDocLocaleShellService,
            CraDocRevisionDiffService craDocRevisionDiffService,
            CraCvdIntakeSlaService craCvdIntakeSlaService,
            CraCvdEmbargoTimerService craCvdEmbargoTimerService,
            CraArt14UpdatePublishService craArt14UpdatePublishService,
            CraArt21PolicyTemplateService craArt21PolicyTemplateService,
            CraManufacturerRaciService craManufacturerRaciService,
            CraManufacturerEvidenceBoardService craManufacturerEvidenceBoardService) {
        this.craArt13ChecklistService = craArt13ChecklistService;
        this.craArt11ObligationCalendarService = craArt11ObligationCalendarService;
        this.craSupportPeriodCountdownService = craSupportPeriodCountdownService;
        this.craProductClassTaxonomyService = craProductClassTaxonomyService;
        this.craDocLocaleShellService = craDocLocaleShellService;
        this.craDocRevisionDiffService = craDocRevisionDiffService;
        this.craCvdIntakeSlaService = craCvdIntakeSlaService;
        this.craCvdEmbargoTimerService = craCvdEmbargoTimerService;
        this.craArt14UpdatePublishService = craArt14UpdatePublishService;
        this.craArt21PolicyTemplateService = craArt21PolicyTemplateService;
        this.craManufacturerRaciService = craManufacturerRaciService;
        this.craManufacturerEvidenceBoardService = craManufacturerEvidenceBoardService;
    }

    @PostMapping("/api/v1/compliance/cra/art13/checklist")
    public Map<String, Object> art13(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craArt13Checklist", craArt13ChecklistService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/art11/obligation-calendar")
    public Map<String, Object> art11(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craArt11Calendar", craArt11ObligationCalendarService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/support-period/countdown")
    public Map<String, Object> supportCountdown(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craSupportCountdown", craSupportPeriodCountdownService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/product-class/taxonomy")
    public Map<String, Object> productClass(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craProductClassTaxonomy", craProductClassTaxonomyService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/doc/locale-shell")
    public Map<String, Object> docLocale(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craDocLocaleShell", craDocLocaleShellService.generate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/doc/revision-diff")
    public Map<String, Object> docDiff(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craDocRevisionDiff", craDocRevisionDiffService.diff(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/cvd/intake-sla")
    public Map<String, Object> cvdIntake(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craCvdIntakeSla", craCvdIntakeSlaService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/cvd/embargo-timer")
    public Map<String, Object> cvdEmbargo(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craCvdEmbargoTimer", craCvdEmbargoTimerService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/art14/update-publish")
    public Map<String, Object> art14(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craArt14UpdatePublish", craArt14UpdatePublishService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/art21/policy-templates")
    public Map<String, Object> art21(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craArt21PolicyTemplates", craArt21PolicyTemplateService.library(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/manufacturer/raci")
    public Map<String, Object> raci(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craManufacturerRaci", craManufacturerRaciService.registry(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/cra-manufacturer/board")
    public Map<String, Object> board(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craManufacturerBoard", craManufacturerEvidenceBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
