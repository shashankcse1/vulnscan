package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.ci.CiBreakGlassService;
import com.vulnscan.engine.ci.CiDxEvidenceBoardService;
import com.vulnscan.engine.ci.CiPathOwnersService;
import com.vulnscan.engine.ci.CiPipelinePlanService;
import com.vulnscan.engine.ci.CiPolicyPackStoreService;
import com.vulnscan.engine.ci.CiPrAnnotateService;
import com.vulnscan.engine.ci.CiScaCacheService;
import com.vulnscan.engine.ci.DxSdkStatusService;
import com.vulnscan.engine.ci.FixPrMetricsService;
import com.vulnscan.engine.ci.PushProtectionForgeService;
import com.vulnscan.engine.ci.ScaReachabilityDeepenService;
import com.vulnscan.engine.ci.WebhookOutboxService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/** Waves 406–419 — CI/DX Phase 5 (pipeline plan, annotate, owners, cache, packs, break-glass, metrics, reachability, push-protection, SDK, outbox, board). */
@RestController
public class CiDxPhase5Controller {

    private final CiPipelinePlanService pipelinePlanService;
    private final CiPrAnnotateService prAnnotateService;
    private final CiPathOwnersService pathOwnersService;
    private final CiScaCacheService scaCacheService;
    private final CiPolicyPackStoreService policyPackStoreService;
    private final CiBreakGlassService breakGlassService;
    private final FixPrMetricsService fixPrMetricsService;
    private final ScaReachabilityDeepenService scaReachabilityDeepenService;
    private final PushProtectionForgeService pushProtectionForgeService;
    private final DxSdkStatusService dxSdkStatusService;
    private final WebhookOutboxService webhookOutboxService;
    private final CiDxEvidenceBoardService ciDxEvidenceBoardService;

    public CiDxPhase5Controller(CiPipelinePlanService pipelinePlanService,
                                CiPrAnnotateService prAnnotateService,
                                CiPathOwnersService pathOwnersService,
                                CiScaCacheService scaCacheService,
                                CiPolicyPackStoreService policyPackStoreService,
                                CiBreakGlassService breakGlassService,
                                FixPrMetricsService fixPrMetricsService,
                                ScaReachabilityDeepenService scaReachabilityDeepenService,
                                PushProtectionForgeService pushProtectionForgeService,
                                DxSdkStatusService dxSdkStatusService,
                                WebhookOutboxService webhookOutboxService,
                                CiDxEvidenceBoardService ciDxEvidenceBoardService) {
        this.pipelinePlanService = pipelinePlanService;
        this.prAnnotateService = prAnnotateService;
        this.pathOwnersService = pathOwnersService;
        this.scaCacheService = scaCacheService;
        this.policyPackStoreService = policyPackStoreService;
        this.breakGlassService = breakGlassService;
        this.fixPrMetricsService = fixPrMetricsService;
        this.scaReachabilityDeepenService = scaReachabilityDeepenService;
        this.pushProtectionForgeService = pushProtectionForgeService;
        this.dxSdkStatusService = dxSdkStatusService;
        this.webhookOutboxService = webhookOutboxService;
        this.ciDxEvidenceBoardService = ciDxEvidenceBoardService;
    }

    @PostMapping("/api/v1/ci/pipeline/plan")
    public Map<String, Object> pipelinePlan(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ciPipelinePlan", pipelinePlanService.plan(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ci/pr/annotate")
    public Map<String, Object> prAnnotate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        UUID scanId = null;
        if (body != null && body.get("scanId") != null && !String.valueOf(body.get("scanId")).isBlank()) {
            try {
                scanId = UUID.fromString(String.valueOf(body.get("scanId")).trim());
            } catch (Exception ignored) {
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ciPrAnnotate", prAnnotateService.annotate(
                scanId, body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ci/path-owners")
    public Map<String, Object> pathOwners(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ciPathOwners", pathOwnersService.map(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ci/sca-cache/plan")
    public Map<String, Object> scaCachePlan(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ciScaCache", scaCacheService.plan(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/ci/sca-cache")
    public Map<String, Object> scaCacheSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return scaCacheService.summary(AuthContext.tenantId());
    }

    @PostMapping("/api/v1/ci/policy-packs/sync")
    public Map<String, Object> policyPackSync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ciPolicyPacks", policyPackStoreService.sync(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/ci/policy-packs")
    public Map<String, Object> policyPacks() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return policyPackStoreService.list(AuthContext.tenantId());
    }

    @PostMapping("/api/v1/ci/policy-packs/{id}/bind")
    public Map<String, Object> policyPackBind(@PathVariable("id") String id,
                                              @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ciPolicyPackBind", policyPackStoreService.bind(
                id, body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ci/break-glass/request")
    public Map<String, Object> breakGlassRequest(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ciBreakGlass", breakGlassService.request(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ci/break-glass/{id}/approve")
    public Map<String, Object> breakGlassApprove(@PathVariable("id") String id,
                                                 @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ciBreakGlass", breakGlassService.approve(
                id, body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/ci/break-glass/active")
    public Map<String, Object> breakGlassActive() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return breakGlassService.active(AuthContext.tenantId());
    }

    @PostMapping("/api/v1/ci/fix-pr/metrics")
    public Map<String, Object> fixPrMetrics(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("fixPrMetrics", fixPrMetricsService.metrics(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ci/sca/reachability/deepen")
    public Map<String, Object> scaReachability(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scaReachabilityDeepen", scaReachabilityDeepenService.deepen(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ci/push-protection/evaluate")
    public Map<String, Object> pushProtection(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("pushProtectionForge", pushProtectionForgeService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/ci/dx/sdk-status")
    public Map<String, Object> sdkStatus() {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dxSdkStatus", dxSdkStatusService.status(AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/ci/webhooks/outbox")
    public Map<String, Object> outboxList() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return webhookOutboxService.list(Map.of(), AuthContext.tenantId());
    }

    @PostMapping("/api/v1/ci/webhooks/outbox")
    public Map<String, Object> outboxEnqueue(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("webhookOutbox", webhookOutboxService.enqueuePoison(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ci/webhooks/outbox/{id}/replay")
    public Map<String, Object> outboxReplay(@PathVariable("id") String id,
                                            @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("webhookOutboxReplay", webhookOutboxService.replay(
                id, body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ci/board")
    public Map<String, Object> ciBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ciDxBoard", ciDxEvidenceBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
