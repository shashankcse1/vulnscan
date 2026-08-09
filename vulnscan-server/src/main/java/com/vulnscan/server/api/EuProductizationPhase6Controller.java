package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CraArt11BinderService;
import com.vulnscan.engine.compliance.CraManufacturerPortalBoardService;
import com.vulnscan.engine.compliance.DoraTlptCampaignService;
import com.vulnscan.engine.compliance.EuAuditorReplayPackService;
import com.vulnscan.engine.compliance.EuAuthorityEdeliverySimService;
import com.vulnscan.engine.compliance.EuCounselI18nCompletenessService;
import com.vulnscan.engine.compliance.EuEvidenceCompletenessService;
import com.vulnscan.engine.compliance.EuEvidenceWizardService;
import com.vulnscan.engine.compliance.EuMultiEntityRollupService;
import com.vulnscan.engine.compliance.EuProductizationEvidenceBoardService;
import com.vulnscan.engine.compliance.MsspWhiteLabelPdfService;
import com.vulnscan.engine.compliance.Nis2CsirtTemplateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 420–433 — EU productization Phase 6 (completeness/wizard/Art.11/TLPT/CSIRT/auditor/counsel/MSSP/eDelivery/portal/entity/board). */
@RestController
public class EuProductizationPhase6Controller {

    private final EuEvidenceCompletenessService completenessService;
    private final EuEvidenceWizardService wizardService;
    private final CraArt11BinderService art11BinderService;
    private final DoraTlptCampaignService tlptCampaignService;
    private final Nis2CsirtTemplateService csirtTemplateService;
    private final EuAuditorReplayPackService auditorReplayPackService;
    private final EuCounselI18nCompletenessService counselI18nService;
    private final MsspWhiteLabelPdfService msspWhiteLabelPdfService;
    private final EuAuthorityEdeliverySimService edeliverySimService;
    private final CraManufacturerPortalBoardService portalBoardService;
    private final EuMultiEntityRollupService multiEntityRollupService;
    private final EuProductizationEvidenceBoardService productizationBoardService;

    public EuProductizationPhase6Controller(EuEvidenceCompletenessService completenessService,
                                            EuEvidenceWizardService wizardService,
                                            CraArt11BinderService art11BinderService,
                                            DoraTlptCampaignService tlptCampaignService,
                                            Nis2CsirtTemplateService csirtTemplateService,
                                            EuAuditorReplayPackService auditorReplayPackService,
                                            EuCounselI18nCompletenessService counselI18nService,
                                            MsspWhiteLabelPdfService msspWhiteLabelPdfService,
                                            EuAuthorityEdeliverySimService edeliverySimService,
                                            CraManufacturerPortalBoardService portalBoardService,
                                            EuMultiEntityRollupService multiEntityRollupService,
                                            EuProductizationEvidenceBoardService productizationBoardService) {
        this.completenessService = completenessService;
        this.wizardService = wizardService;
        this.art11BinderService = art11BinderService;
        this.tlptCampaignService = tlptCampaignService;
        this.csirtTemplateService = csirtTemplateService;
        this.auditorReplayPackService = auditorReplayPackService;
        this.counselI18nService = counselI18nService;
        this.msspWhiteLabelPdfService = msspWhiteLabelPdfService;
        this.edeliverySimService = edeliverySimService;
        this.portalBoardService = portalBoardService;
        this.multiEntityRollupService = multiEntityRollupService;
        this.productizationBoardService = productizationBoardService;
    }

    @PostMapping("/api/v1/compliance/eu/evidence/completeness")
    public Map<String, Object> completeness(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euEvidenceCompleteness", completenessService.score(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/evidence/wizard")
    public Map<String, Object> wizard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euEvidenceWizard", wizardService.plan(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/art11/binder")
    public Map<String, Object> art11Bind(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craArt11Binder", art11BinderService.bind(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/compliance/cra/art11/binder")
    public Map<String, Object> art11List() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return art11BinderService.list(AuthContext.tenantId());
    }

    @PostMapping("/api/v1/compliance/dora/tlpt/campaigns/sync")
    public Map<String, Object> tlptSync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("doraTlptCampaigns", tlptCampaignService.sync(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/dora/tlpt/campaigns/evaluate")
    public Map<String, Object> tlptEvaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("doraTlptCampaigns", tlptCampaignService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/compliance/nis2/csirt/templates")
    public Map<String, Object> csirtTemplates() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return csirtTemplateService.list(Map.of(), AuthContext.tenantId());
    }

    @PostMapping("/api/v1/compliance/nis2/csirt/templates/render")
    public Map<String, Object> csirtRender(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nis2CsirtTemplate", csirtTemplateService.render(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/auditor-pack/replay")
    public Map<String, Object> auditorReplay(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euAuditorReplayPack", auditorReplayPackService.generate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/auditor-pack/export")
    public Map<String, Object> auditorExport(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euAuditorReplayPack", auditorReplayPackService.export(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/counsel-pack/i18n/completeness")
    public Map<String, Object> counselI18n(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euCounselI18n", counselI18nService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/mssp/white-label/pdf/preview")
    public Map<String, Object> msspPdfPreview(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("msspWhiteLabelPdf", msspWhiteLabelPdfService.preview(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/authority/edelivery/simulate")
    public Map<String, Object> edeliverySim(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euAuthorityEdelivery", edeliverySimService.simulate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/cra/portal/board")
    public Map<String, Object> portalBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("craPortalBoard", portalBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/entities/rollup")
    public Map<String, Object> entityRollup(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euMultiEntityRollup", multiEntityRollupService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/eu/productization/board")
    public Map<String, Object> productizationBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euProductizationBoard", productizationBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
