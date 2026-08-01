package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.ci.CiDecorateService;
import com.vulnscan.engine.policy.AnalysisPolicyService;
import com.vulnscan.engine.policy.AssignRuleService;
import com.vulnscan.engine.policy.IgnorePolicyService;
import com.vulnscan.engine.policy.RulePackService;
import com.vulnscan.engine.policy.IacRulesetService;
import com.vulnscan.engine.policy.NucleiTemplatesetService;
import com.vulnscan.engine.policy.QualityProfileService;
import com.vulnscan.engine.policy.SemgrepRulesetService;
import com.vulnscan.engine.policy.ZapPolicyService;
import com.vulnscan.engine.portfolio.PortfolioAnalysisService;
import com.vulnscan.engine.portfolio.PortfolioService;
import com.vulnscan.engine.portfolio.VulnerabilityAnalysisService;
import com.vulnscan.engine.sbom.SbomDiffService;
import com.vulnscan.engine.service.ScanService;
import com.vulnscan.engine.supplychain.SlsaVerifierService;
import com.vulnscan.engine.supplychain.SupplyChainAttestService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 37/38 — analysis policy, ignores, CI decorate, assign rules, SBOM diff, portfolio vulns.
 * Wave 55 — DT analysis depth (summary, CVE/component drilldown, metrics, trend, portfolio evaluate).
 * Wave 59 — DT vulnerability analysis state write-path + VEX/suppression bridge.
 * Wave 67 — Semgrep project ruleset registry + app bindings.
 * Wave 68 — Sonar quality profiles lite (per-language rule activation).
 * Wave 71 — Trivy/Checkov IaC ruleset registry + app bindings.
 * Wave 73 — Nuclei template registry + app bindings.
 * Wave 75 — OWASP ZAP policy / scan context registry + app bindings.
 */
@RestController
@RequestMapping("/api/v1")
public class OssAnalysisController {

    private final AnalysisPolicyService analysisPolicyService;
    private final IgnorePolicyService ignorePolicyService;
    private final CiDecorateService ciDecorateService;
    private final PortfolioService portfolioService;
    private final PortfolioAnalysisService portfolioAnalysisService;
    private final VulnerabilityAnalysisService vulnerabilityAnalysisService;
    private final RulePackService rulePackService;
    private final ScanService scanService;
    private final AssignRuleService assignRuleService;
    private final SbomDiffService sbomDiffService;
    private final SupplyChainAttestService supplyChainAttestService;
    private final SlsaVerifierService slsaVerifierService;
    private final SemgrepRulesetService semgrepRulesetService;
    private final QualityProfileService qualityProfileService;
    private final IacRulesetService iacRulesetService;
    private final NucleiTemplatesetService nucleiTemplatesetService;
    private final ZapPolicyService zapPolicyService;

    public OssAnalysisController(AnalysisPolicyService analysisPolicyService,
                                 IgnorePolicyService ignorePolicyService,
                                 CiDecorateService ciDecorateService,
                                 PortfolioService portfolioService,
                                 PortfolioAnalysisService portfolioAnalysisService,
                                 VulnerabilityAnalysisService vulnerabilityAnalysisService,
                                 RulePackService rulePackService,
                                 ScanService scanService,
                                 AssignRuleService assignRuleService,
                                 SbomDiffService sbomDiffService,
                                 SupplyChainAttestService supplyChainAttestService,
                                 SlsaVerifierService slsaVerifierService,
                                 SemgrepRulesetService semgrepRulesetService,
                                 QualityProfileService qualityProfileService,
                                 IacRulesetService iacRulesetService,
                                 NucleiTemplatesetService nucleiTemplatesetService,
                                 ZapPolicyService zapPolicyService) {
        this.analysisPolicyService = analysisPolicyService;
        this.ignorePolicyService = ignorePolicyService;
        this.ciDecorateService = ciDecorateService;
        this.portfolioService = portfolioService;
        this.portfolioAnalysisService = portfolioAnalysisService;
        this.vulnerabilityAnalysisService = vulnerabilityAnalysisService;
        this.rulePackService = rulePackService;
        this.scanService = scanService;
        this.assignRuleService = assignRuleService;
        this.sbomDiffService = sbomDiffService;
        this.supplyChainAttestService = supplyChainAttestService;
        this.slsaVerifierService = slsaVerifierService;
        this.semgrepRulesetService = semgrepRulesetService;
        this.qualityProfileService = qualityProfileService;
        this.iacRulesetService = iacRulesetService;
        this.nucleiTemplatesetService = nucleiTemplatesetService;
        this.zapPolicyService = zapPolicyService;
    }

    @GetMapping("/analysis/policy")
    public Map<String, Object> getAnalysisPolicy() {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>(analysisPolicyService.get(AuthContext.tenantId()));
        out.put("cue", "Dependency-Track analysis policy — severity + license + EPSS + SBOM freshness");
        return out;
    }

    @PutMapping("/analysis/policy")
    public Map<String, Object> putAnalysisPolicy(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return analysisPolicyService.put(body, AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/analysis/policy/evaluate")
    public Map<String, Object> evaluatePolicy(@RequestBody(required = false) Map<String, Object> body,
                                              @RequestParam(required = false) UUID scanId) {
        AuthContext.requireAtLeast(Role.VIEWER);
        UUID id = scanId;
        if (id == null && body != null && body.get("scanId") != null) {
            id = UUID.fromString(String.valueOf(body.get("scanId")));
        }
        if (id == null) throw new IllegalArgumentException("scanId is required");
        var job = scanService.get(id)
                .filter(j -> scanService.visibleToTenant(j, AuthContext.tenantId()))
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
        Map<String, Object> ctx = new LinkedHashMap<>();
        ctx.put("target", job.getTarget());
        if (body != null) {
            if (body.get("applicationId") != null) ctx.put("applicationId", body.get("applicationId"));
            if (body.get("sbomId") != null) ctx.put("sbomId", body.get("sbomId"));
            if (body.get("target") != null) ctx.put("target", body.get("target"));
        }
        Map<String, Object> result = analysisPolicyService.evaluate(
                scanService.findings(job.getId()), AuthContext.tenantId(), ctx);
        result.put("scanId", id.toString());
        return result;
    }

    @GetMapping("/supply-chain/attestations")
    public Map<String, Object> attestations(@RequestParam(defaultValue = "40") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return slsaVerifierService.summary(limit);
    }

    @GetMapping("/supply-chain/attestations/policy")
    public Map<String, Object> attestPolicy() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return slsaVerifierService.policy();
    }

    @GetMapping("/supply-chain/attestations/builders")
    public Map<String, Object> attestBuilders() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return slsaVerifierService.builders();
    }

    @GetMapping("/supply-chain/attestations/subjects/{digest}")
    public Map<String, Object> attestSubject(@PathVariable String digest) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return slsaVerifierService.subject(digest);
    }

    @PostMapping("/supply-chain/attestations/verify")
    public Map<String, Object> attestVerify(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return slsaVerifierService.verify(body == null ? Map.of() : body);
    }

    @PostMapping("/supply-chain/attestations/verify/batch")
    public Map<String, Object> attestVerifyBatch(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return slsaVerifierService.verifyBatch(body == null ? Map.of() : body);
    }

    @PostMapping("/supply-chain/attestations/policy/evaluate")
    public Map<String, Object> attestPolicyEvaluate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return slsaVerifierService.evaluatePolicy(body == null ? Map.of() : body);
    }

    @GetMapping("/policies/ignores")
    public Map<String, Object> listIgnores() {
        AuthContext.requireAtLeast(Role.VIEWER);
        List<Map<String, Object>> rules = ignorePolicyService.list(AuthContext.tenantId());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("rules", rules);
        out.put("count", rules.size());
        out.put("cue", "Trivy-ignore / .vulnscanignore style filters");
        return out;
    }

    @PutMapping("/policies/ignores")
    public Map<String, Object> addIgnore(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return ignorePolicyService.add(body, AuthContext.tenantId(), AuthContext.subject());
    }

    @DeleteMapping("/policies/ignores/{id}")
    public Map<String, Object> deleteIgnore(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return ignorePolicyService.delete(id, AuthContext.subject());
    }

    /** Wave 47 — preview ignore match count before save. */
    @PostMapping("/policies/ignores/preview")
    public Map<String, Object> previewIgnore(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return ignorePolicyService.preview(body, AuthContext.tenantId());
    }

    /** Wave 47 — remove expired ignore rules (+ optional notify). */
    @PostMapping("/policies/ignores/expire-sweep")
    public Map<String, Object> expireIgnores(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        boolean notify = body != null && Boolean.parseBoolean(String.valueOf(body.getOrDefault("notify", "false")));
        return ignorePolicyService.expireSweep(AuthContext.tenantId(), AuthContext.subject(), notify);
    }

    @PostMapping("/policies/rules")
    public Map<String, Object> uploadRule(@RequestParam(defaultValue = "sast") String family,
                                          @RequestBody String yamlBody) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return rulePackService.upload(family, yamlBody, AuthContext.subject());
    }

    /** Wave 47 — Semgrep-style rule pack health. */
    @GetMapping("/policies/rules/health")
    public Map<String, Object> rulesHealth() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return rulePackService.health();
    }

    /** Wave 47 — validate custom rule YAML (dry-run). */
    @PostMapping("/policies/rules/validate")
    public Map<String, Object> validateRule(@RequestBody String yamlBody) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return rulePackService.validate(yamlBody);
    }

    /** Wave 47 — dry-run rule pack against fixture text/path. */
    @PostMapping("/policies/rules/test")
    public Map<String, Object> testRules(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return rulePackService.test(body == null ? Map.of() : body);
    }

    // --- Wave 67: Semgrep project ruleset registry ---

    @GetMapping("/policies/rulesets")
    public Map<String, Object> listRulesets(@RequestParam(required = false) String kind,
                                            @RequestParam(required = false) Boolean enabled) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return semgrepRulesetService.list(AuthContext.tenantId(), kind, enabled);
    }

    @PostMapping("/policies/rulesets")
    public Map<String, Object> createRuleset(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return semgrepRulesetService.create(body, AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/policies/rulesets/{id}")
    public Map<String, Object> getRuleset(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return semgrepRulesetService.get(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PutMapping("/policies/rulesets/{id}")
    public Map<String, Object> updateRuleset(@PathVariable UUID id,
                                             @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return semgrepRulesetService.update(id, body, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @DeleteMapping("/policies/rulesets/{id}")
    public Map<String, Object> deleteRuleset(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return semgrepRulesetService.delete(id, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PostMapping("/policies/rulesets/validate")
    public Map<String, Object> validateRuleset(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return semgrepRulesetService.validate(body == null ? Map.of() : body);
    }

    @PostMapping("/policies/rulesets/resolve")
    public Map<String, Object> resolveRuleset(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return semgrepRulesetService.resolve(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    @GetMapping("/applications/{id}/rulesets")
    public Map<String, Object> appRulesets(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return semgrepRulesetService.listBindings(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PutMapping("/applications/{id}/rulesets")
    public Map<String, Object> bindAppRulesets(@PathVariable UUID id,
                                               @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return semgrepRulesetService.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/applications/{id}/rulesets/preview")
    public Map<String, Object> previewAppRulesets(@PathVariable UUID id,
                                                  @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return semgrepRulesetService.preview(id, body == null ? Map.of() : body);
    }

    // --- Wave 68: Sonar quality profiles lite ---

    @GetMapping("/policies/quality-profiles")
    public Map<String, Object> listQualityProfiles(@RequestParam(required = false) String language,
                                                   @RequestParam(required = false) Boolean enabled) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return qualityProfileService.list(AuthContext.tenantId(), language, enabled);
    }

    @PostMapping("/policies/quality-profiles")
    public Map<String, Object> createQualityProfile(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return qualityProfileService.create(body, AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/policies/quality-profiles/validate")
    public Map<String, Object> validateQualityProfile(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return qualityProfileService.validate(body == null ? Map.of() : body);
    }

    @PostMapping("/policies/quality-profiles/resolve")
    public Map<String, Object> resolveQualityProfile(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return qualityProfileService.resolve(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    @PostMapping("/policies/quality-profiles/copy")
    public Map<String, Object> copyQualityProfile(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return qualityProfileService.copy(body, AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/policies/quality-profiles/{id}")
    public Map<String, Object> getQualityProfile(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return qualityProfileService.get(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PutMapping("/policies/quality-profiles/{id}")
    public Map<String, Object> updateQualityProfile(@PathVariable UUID id,
                                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return qualityProfileService.update(id, body, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @DeleteMapping("/policies/quality-profiles/{id}")
    public Map<String, Object> deleteQualityProfile(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return qualityProfileService.delete(id, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @GetMapping("/policies/quality-profiles/{id}/activations")
    public Map<String, Object> listActivations(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return qualityProfileService.listActivations(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PutMapping("/policies/quality-profiles/{id}/activations")
    public Map<String, Object> putActivations(@PathVariable UUID id,
                                              @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return qualityProfileService.putActivations(id, body, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/policies/quality-profiles/{id}/activate")
    public Map<String, Object> activateRule(@PathVariable UUID id,
                                            @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return qualityProfileService.activate(id, body, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/policies/quality-profiles/{id}/deactivate")
    public Map<String, Object> deactivateRule(@PathVariable UUID id,
                                              @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return qualityProfileService.deactivate(id, body, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/applications/{id}/quality-profiles")
    public Map<String, Object> appQualityProfiles(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return qualityProfileService.listBindings(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PutMapping("/applications/{id}/quality-profiles")
    public Map<String, Object> bindAppQualityProfiles(@PathVariable UUID id,
                                                      @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return qualityProfileService.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/applications/{id}/quality-profiles/preview")
    public Map<String, Object> previewAppQualityProfiles(@PathVariable UUID id,
                                                         @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return qualityProfileService.preview(id, body == null ? Map.of() : body);
    }

    // --- Wave 71: Trivy/Checkov IaC ruleset registry ---

    @GetMapping("/policies/iac-rulesets")
    public Map<String, Object> listIacRulesets(@RequestParam(required = false) String engine,
                                               @RequestParam(required = false) Boolean enabled) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return iacRulesetService.list(AuthContext.tenantId(), engine, enabled);
    }

    @PostMapping("/policies/iac-rulesets")
    public Map<String, Object> createIacRuleset(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return iacRulesetService.create(body, AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/policies/iac-rulesets/validate")
    public Map<String, Object> validateIacRuleset(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return iacRulesetService.validate(body == null ? Map.of() : body);
    }

    @PostMapping("/policies/iac-rulesets/resolve")
    public Map<String, Object> resolveIacRuleset(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return iacRulesetService.resolve(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    @GetMapping("/policies/iac-rulesets/{id}")
    public Map<String, Object> getIacRuleset(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return iacRulesetService.get(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PutMapping("/policies/iac-rulesets/{id}")
    public Map<String, Object> updateIacRuleset(@PathVariable UUID id,
                                                @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return iacRulesetService.update(id, body, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @DeleteMapping("/policies/iac-rulesets/{id}")
    public Map<String, Object> deleteIacRuleset(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return iacRulesetService.delete(id, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @GetMapping("/applications/{id}/iac-rulesets")
    public Map<String, Object> appIacRulesets(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return iacRulesetService.listBindings(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PutMapping("/applications/{id}/iac-rulesets")
    public Map<String, Object> bindAppIacRulesets(@PathVariable UUID id,
                                                  @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return iacRulesetService.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/applications/{id}/iac-rulesets/preview")
    public Map<String, Object> previewAppIacRulesets(@PathVariable UUID id,
                                                     @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return iacRulesetService.preview(id, body == null ? Map.of() : body);
    }

    // --- Wave 73: Nuclei template registry ---

    @GetMapping("/policies/nuclei-templatesets")
    public Map<String, Object> listNucleiTemplatesets(@RequestParam(required = false) Boolean enabled) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return nucleiTemplatesetService.list(AuthContext.tenantId(), enabled);
    }

    @PostMapping("/policies/nuclei-templatesets")
    public Map<String, Object> createNucleiTemplateset(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return nucleiTemplatesetService.create(body, AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/policies/nuclei-templatesets/validate")
    public Map<String, Object> validateNucleiTemplateset(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return nucleiTemplatesetService.validate(body == null ? Map.of() : body);
    }

    @PostMapping("/policies/nuclei-templatesets/resolve")
    public Map<String, Object> resolveNucleiTemplateset(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return nucleiTemplatesetService.resolve(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    @GetMapping("/policies/nuclei-templatesets/{id}")
    public Map<String, Object> getNucleiTemplateset(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return nucleiTemplatesetService.get(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PutMapping("/policies/nuclei-templatesets/{id}")
    public Map<String, Object> updateNucleiTemplateset(@PathVariable UUID id,
                                                       @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return nucleiTemplatesetService.update(id, body, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @DeleteMapping("/policies/nuclei-templatesets/{id}")
    public Map<String, Object> deleteNucleiTemplateset(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return nucleiTemplatesetService.delete(id, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @GetMapping("/applications/{id}/nuclei-templatesets")
    public Map<String, Object> appNucleiTemplatesets(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return nucleiTemplatesetService.listBindings(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PutMapping("/applications/{id}/nuclei-templatesets")
    public Map<String, Object> bindAppNucleiTemplatesets(@PathVariable UUID id,
                                                         @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return nucleiTemplatesetService.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/applications/{id}/nuclei-templatesets/preview")
    public Map<String, Object> previewAppNucleiTemplatesets(@PathVariable UUID id,
                                                            @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return nucleiTemplatesetService.preview(id, body == null ? Map.of() : body);
    }

    // --- Wave 75: OWASP ZAP policy / scan context registry ---

    @GetMapping("/policies/zap-policies")
    public Map<String, Object> listZapPolicies(@RequestParam(required = false) String scanMode,
                                               @RequestParam(required = false) Boolean enabled) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return zapPolicyService.list(AuthContext.tenantId(), scanMode, enabled);
    }

    @PostMapping("/policies/zap-policies")
    public Map<String, Object> createZapPolicy(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return zapPolicyService.create(body, AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/policies/zap-policies/validate")
    public Map<String, Object> validateZapPolicy(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return zapPolicyService.validate(body == null ? Map.of() : body);
    }

    @PostMapping("/policies/zap-policies/resolve")
    public Map<String, Object> resolveZapPolicy(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return zapPolicyService.resolve(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    @GetMapping("/policies/zap-policies/{id}")
    public Map<String, Object> getZapPolicy(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return zapPolicyService.get(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PutMapping("/policies/zap-policies/{id}")
    public Map<String, Object> updateZapPolicy(@PathVariable UUID id,
                                               @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return zapPolicyService.update(id, body, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @DeleteMapping("/policies/zap-policies/{id}")
    public Map<String, Object> deleteZapPolicy(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return zapPolicyService.delete(id, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @GetMapping("/applications/{id}/zap-policies")
    public Map<String, Object> appZapPolicies(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return zapPolicyService.listBindings(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PutMapping("/applications/{id}/zap-policies")
    public Map<String, Object> bindAppZapPolicies(@PathVariable UUID id,
                                                  @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return zapPolicyService.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/applications/{id}/zap-policies/preview")
    public Map<String, Object> previewAppZapPolicies(@PathVariable UUID id,
                                                     @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return zapPolicyService.preview(id, body == null ? Map.of() : body);
    }

    @GetMapping("/policies/assign-rules")
    public Map<String, Object> listAssignRules() {
        AuthContext.requireAtLeast(Role.VIEWER);
        List<Map<String, Object>> rules = assignRuleService.list(AuthContext.tenantId());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("rules", rules);
        out.put("count", rules.size());
        out.put("cue", "Auto-assignment rules — POST /cnapp/program/auto-triage/apply");
        return out;
    }

    @PostMapping("/policies/assign-rules")
    public Map<String, Object> createAssignRule(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return assignRuleService.create(body, AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/policies/assign-rules/templates")
    public Map<String, Object> assignRuleTemplates() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return assignRuleService.templates();
    }

    @PostMapping("/policies/assign-rules/templates/{templateId}")
    public Map<String, Object> installAssignRuleTemplate(@PathVariable String templateId,
                                                         @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return assignRuleService.installTemplate(templateId, body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @DeleteMapping("/policies/assign-rules/{id}")
    public Map<String, Object> deleteAssignRule(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return assignRuleService.delete(id, AuthContext.subject());
    }

    @PostMapping("/scans/{id}/ci/decorate")
    public Map<String, Object> decorate(@PathVariable UUID id, @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        scanService.get(id)
                .filter(j -> scanService.visibleToTenant(j, AuthContext.tenantId()))
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
        return ciDecorateService.decorate(id, body == null ? Map.of() : body, AuthContext.subject());
    }

    @GetMapping("/portfolio/{id}/vulnerabilities")
    public Map<String, Object> portfolioVulns(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return portfolioService.vulnerabilities(id);
    }

    @GetMapping("/portfolio/analysis/summary")
    public Map<String, Object> analysisSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>(
                portfolioAnalysisService.analysisSummary(AuthContext.tenantId()));
        vulnerabilityAnalysisService.enrichSummary(out, AuthContext.tenantId());
        return out;
    }

    @GetMapping("/portfolio/cves/{cveId}")
    public Map<String, Object> cveImpact(@PathVariable String cveId) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>(
                portfolioAnalysisService.cveImpact(cveId, AuthContext.tenantId()));
        vulnerabilityAnalysisService.enrichCveImpact(out, cveId);
        return out;
    }

    // --- Wave 59: DT vulnerability analysis state ---

    @GetMapping("/portfolio/analysis/states")
    public Map<String, Object> listAnalysisStates(@RequestParam(required = false) UUID applicationId,
                                                  @RequestParam(required = false) String cveId,
                                                  @RequestParam(required = false) String component,
                                                  @RequestParam(required = false) String state,
                                                  @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("states", vulnerabilityAnalysisService.list(applicationId, cveId, component, state, limit));
        out.put("rollup", vulnerabilityAnalysisService.rollup(AuthContext.tenantId()));
        out.put("cue", "DT vulnerability analysis states — PUT to set component×CVE triage");
        return out;
    }

    @GetMapping("/portfolio/analysis/states/rollup")
    public Map<String, Object> analysisStateRollup() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return vulnerabilityAnalysisService.rollup(AuthContext.tenantId());
    }

    @PutMapping("/portfolio/analysis/states")
    public Map<String, Object> upsertAnalysisState(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return vulnerabilityAnalysisService.upsert(body, AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/portfolio/analysis/states/bulk")
    public Map<String, Object> bulkAnalysisStates(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return vulnerabilityAnalysisService.bulk(body, AuthContext.subject(), AuthContext.tenantId());
    }

    @GetMapping("/portfolio/{id}/analysis/states")
    public Map<String, Object> appAnalysisStates(@PathVariable UUID id,
                                                 @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", id.toString());
        out.put("states", vulnerabilityAnalysisService.list(id, null, null, null, limit));
        out.put("cue", "Project-scoped DT analysis states");
        return out;
    }

    @GetMapping("/portfolio/analysis/states/{id}")
    public Map<String, Object> getAnalysisState(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return vulnerabilityAnalysisService.get(id);
    }

    @PostMapping("/portfolio/analysis/states/{id}/apply-vex")
    public Map<String, Object> applyAnalysisVex(@PathVariable UUID id,
                                                @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return vulnerabilityAnalysisService.applyVex(id, body == null ? Map.of() : body,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @GetMapping("/portfolio/analysis/component-vulns")
    public Map<String, Object> componentVulns(@RequestParam String component,
                                              @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return portfolioAnalysisService.componentVulnerabilities(component, AuthContext.tenantId(), limit);
    }

    @GetMapping("/portfolio/{id}/components")
    public Map<String, Object> appComponents(@PathVariable UUID id,
                                             @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return portfolioAnalysisService.applicationComponents(id, limit);
    }

    @GetMapping("/portfolio/{id}/vulnerabilities/metrics")
    public Map<String, Object> vulnMetrics(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return portfolioAnalysisService.vulnerabilityMetrics(id);
    }

    @GetMapping("/portfolio/{id}/vulnerabilities/trend")
    public Map<String, Object> vulnTrend(@PathVariable UUID id,
                                         @RequestParam(defaultValue = "30") int days) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return portfolioAnalysisService.vulnerabilityTrend(id, days);
    }

    @PostMapping("/portfolio/{id}/vulnerabilities/snapshot")
    public Map<String, Object> vulnSnapshot(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return portfolioAnalysisService.captureSnapshot(id, AuthContext.subject());
    }

    @PostMapping("/analysis/policy/evaluate/portfolio")
    public Map<String, Object> evaluatePortfolio(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return portfolioAnalysisService.evaluatePortfolio(AuthContext.tenantId(),
                body == null ? Map.of() : body);
    }

    @GetMapping("/sboms/{id}/diff")
    public Map<String, Object> sbomDiff(@PathVariable UUID id, @RequestParam UUID against) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sbomDiffService.diff(id, against);
    }

    @GetMapping("/applications/{id}/sboms/diff")
    public Map<String, Object> appSbomDiff(@PathVariable UUID id,
                                           @RequestParam UUID from,
                                           @RequestParam UUID to) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return sbomDiffService.diffApplication(id, from, to);
    }
}
