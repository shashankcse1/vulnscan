package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CsafPublicAdvisoryIndexService;
import com.vulnscan.engine.compliance.CraPublicDocService;
import com.vulnscan.engine.compliance.CraPublicDossierExcerptService;
import com.vulnscan.engine.compliance.CraPublicSbomService;
import com.vulnscan.engine.compliance.CraPublicRiskClassService;
import com.vulnscan.engine.compliance.CraPublicPortalMetaService;
import com.vulnscan.engine.compliance.CraPublicTransparencyIndexService;
import com.vulnscan.engine.compliance.CraTransparencyService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Wave 139 — CRA Art.13/14 public transparency endpoints (anonymous GET).
 */
@RestController
@RequestMapping("/api/v1/public/cra")
public class CraTransparencyPublicController {

    private final CraTransparencyService service;
    private final CraPublicSbomService publicSbomService;
    private final CraPublicDossierExcerptService publicDossierExcerptService;
    private final CraPublicDocService publicDocService;
    private final CraPublicTransparencyIndexService publicIndexService;
    private final CraPublicRiskClassService publicRiskClassService;
    private final CsafPublicAdvisoryIndexService publicAdvisoryService;
    private final CraPublicPortalMetaService publicPortalService;

    public CraTransparencyPublicController(CraTransparencyService service,
                                           CraPublicSbomService publicSbomService,
                                           CraPublicDossierExcerptService publicDossierExcerptService,
                                           CraPublicDocService publicDocService,
                                           CraPublicTransparencyIndexService publicIndexService,
                                           CraPublicRiskClassService publicRiskClassService,
                                           CsafPublicAdvisoryIndexService publicAdvisoryService,
                                           CraPublicPortalMetaService publicPortalService) {
        this.service = service;
        this.publicSbomService = publicSbomService;
        this.publicDossierExcerptService = publicDossierExcerptService;
        this.publicDocService = publicDocService;
        this.publicIndexService = publicIndexService;
        this.publicRiskClassService = publicRiskClassService;
        this.publicAdvisoryService = publicAdvisoryService;
        this.publicPortalService = publicPortalService;
    }

    @GetMapping("/products")
    public Map<String, Object> products() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(handle(() -> service.listPublicProducts(AuthContext.tenantId())));
    }

    @GetMapping("/products/{remoteId}")
    public Map<String, Object> product(@PathVariable("remoteId") String remoteId) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(handle(() -> service.getPublicProduct(remoteId, AuthContext.tenantId())));
    }

    @GetMapping("/support-periods")
    public Map<String, Object> supportPeriods() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(handle(() -> service.supportPeriods(AuthContext.tenantId())));
    }

    /** Wave 284 — iCalendar feed for CRA support-period end dates. */
    @GetMapping(value = "/support-periods.ics", produces = "text/calendar")
    public ResponseEntity<String> supportPeriodsIcs() {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return ResponseEntity.ok()
                    .contentType(MediaType.parseMediaType("text/calendar"))
                    .body(service.supportPeriodsIcs(AuthContext.tenantId()));
        } catch (IllegalStateException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,
                    e.getMessage() == null ? "not found" : e.getMessage());
        }
    }

    @GetMapping("/disclosure-policy")
    public Map<String, Object> disclosurePolicy() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(handle(() -> service.disclosurePolicy(AuthContext.tenantId())));
    }

    @GetMapping(value = "/security.txt", produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> securityTxt() {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return ResponseEntity.ok()
                    .contentType(MediaType.TEXT_PLAIN)
                    .body(service.securityTxt(AuthContext.tenantId()));
        } catch (IllegalStateException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,
                    e.getMessage() == null ? "not found" : e.getMessage());
        }
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(handle(() -> service.summary(AuthContext.tenantId())));
    }

    /** Wave 143 — CRA Art.20 public SBOM list (published only, no full documents). */
    @GetMapping("/sboms")
    public Map<String, Object> sboms() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrapSbom(handle(() -> publicSbomService.listPublished(AuthContext.tenantId())));
    }

    /** Wave 143 — CRA Art.20 public SBOM document download. */
    @GetMapping("/sboms/{productRemoteId}")
    public Map<String, Object> sbom(@PathVariable("productRemoteId") String productRemoteId) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrapSbom(handle(() -> publicSbomService.getPublishedDocument(productRemoteId,
                AuthContext.tenantId())));
    }

    /** Wave 149 — CRA public dossier section excerpts list (published products + counts). */
    @GetMapping("/dossiers")
    public Map<String, Object> dossiers() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrapDossierExcerpt(handle(() -> publicDossierExcerptService.listPublishedProducts(
                AuthContext.tenantId())));
    }

    /** Wave 149 — CRA public dossier section excerpts for product (redacted cues only). */
    @GetMapping("/dossiers/{productRemoteId}")
    public Map<String, Object> dossierExcerpts(@PathVariable("productRemoteId") String productRemoteId) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrapDossierExcerpt(handle(() -> publicDossierExcerptService.getPublishedExcerpts(
                productRemoteId, AuthContext.tenantId())));
    }

    /** Wave 151 — CRA public DoC list (published only, no full documents). */
    @GetMapping("/docs")
    public Map<String, Object> docs() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrapPublicDoc(handle(() -> publicDocService.listPublished(AuthContext.tenantId())));
    }

    /** Wave 151 — CRA public DoC document download (signed JSON). */
    @GetMapping("/docs/{productRemoteId}")
    public Map<String, Object> doc(@PathVariable("productRemoteId") String productRemoteId) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrapPublicDoc(handle(() -> publicDocService.getPublishedDocument(productRemoteId,
                AuthContext.tenantId())));
    }

    /** Wave 156 — CRA combined transparency index (ACTIVE products + SBOM/DoC/excerpt counts). */
    @GetMapping("/index")
    public Map<String, Object> index() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrapPublicIndex(handle(() -> publicIndexService.listPublicIndex(AuthContext.tenantId())));
    }

    /** Wave 166 — CRA public risk-class list (published ACTIVE cues only, no internal UUIDs). */
    @GetMapping("/risk-classes")
    public Map<String, Object> riskClasses() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrapPublicRiskClass(handle(() -> publicRiskClassService.listPublished(AuthContext.tenantId())));
    }

    /** Wave 166 — CRA public risk-class for product. */
    @GetMapping("/risk-classes/{productRemoteId}")
    public Map<String, Object> riskClass(@PathVariable("productRemoteId") String productRemoteId) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrapPublicRiskClass(handle(() -> publicRiskClassService.getPublished(productRemoteId,
                AuthContext.tenantId())));
    }

    /** Wave 172/287 — CRA public manufacturer portal meta (org cues + counts + link map + i18n). */
    @GetMapping("/portal")
    public Map<String, Object> portal(@RequestParam(defaultValue = "en") String lang) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrapPublicPortal(handle(() -> publicPortalService.publicPortal(AuthContext.tenantId(), lang)));
    }

    /** Wave 169 — CSAF public advisory list (published only). */
    @GetMapping("/advisories")
    public Map<String, Object> advisories() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrapPublicAdvisory(handle(() -> publicAdvisoryService.listPublished(AuthContext.tenantId())));
    }

    /** Wave 169 — CSAF public advisory document cue. */
    @GetMapping("/advisories/{remoteId}")
    public Map<String, Object> advisory(@PathVariable("remoteId") String remoteId) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrapPublicAdvisory(handle(() -> publicAdvisoryService.getPublishedDocument(remoteId,
                AuthContext.tenantId())));
    }

    private Map<String, Object> handle(java.util.function.Supplier<Map<String, Object>> fn) {
        try {
            return fn.get();
        } catch (IllegalStateException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,
                    e.getMessage() == null ? "not found" : e.getMessage());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,
                    e.getMessage() == null ? "not found" : e.getMessage());
        }
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("transparency", data);
        return out;
    }

    private static Map<String, Object> wrapSbom(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("publicSbom", data);
        return out;
    }

    private static Map<String, Object> wrapDossierExcerpt(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("publicDossierExcerpt", data);
        return out;
    }

    private static Map<String, Object> wrapPublicDoc(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("publicDoc", data);
        return out;
    }

    private static Map<String, Object> wrapPublicIndex(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("publicIndex", data);
        return out;
    }

    private static Map<String, Object> wrapPublicRiskClass(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("publicRiskClass", data);
        return out;
    }

    private static Map<String, Object> wrapPublicAdvisory(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("publicAdvisory", data);
        return out;
    }

    private static Map<String, Object> wrapPublicPortal(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("publicPortal", data);
        return out;
    }
}
