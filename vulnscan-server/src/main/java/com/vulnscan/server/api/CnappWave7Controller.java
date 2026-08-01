package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.cnapp.CnappQueryLimits;
import com.vulnscan.engine.cnapp.ContinuousDetectService;
import com.vulnscan.engine.cnapp.DailyDigestService;
import com.vulnscan.engine.cnapp.DetectPathOpsService;
import com.vulnscan.engine.cnapp.DetectRemediationService;
import com.vulnscan.engine.cnapp.DetectionAnalyticsService;
import com.vulnscan.server.security.AuthContext;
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
 * Wave 7 — Detection → Path → Fix APIs (days 1–3 of the 30-day roadmap).
 */
@RestController
@RequestMapping("/api/v1/cnapp")
public class CnappWave7Controller {

    private final DetectionAnalyticsService detectionAnalyticsService;
    private final DetectPathOpsService detectPathOpsService;
    private final DetectRemediationService detectRemediationService;
    private final DailyDigestService dailyDigestService;
    private final ContinuousDetectService continuousDetectService;

    public CnappWave7Controller(DetectionAnalyticsService detectionAnalyticsService,
                                DetectPathOpsService detectPathOpsService,
                                DetectRemediationService detectRemediationService,
                                DailyDigestService dailyDigestService,
                                ContinuousDetectService continuousDetectService) {
        this.detectionAnalyticsService = detectionAnalyticsService;
        this.detectPathOpsService = detectPathOpsService;
        this.detectRemediationService = detectRemediationService;
        this.dailyDigestService = dailyDigestService;
        this.continuousDetectService = continuousDetectService;
    }

    @GetMapping("/detect/timeline")
    public Map<String, Object> timeline(@RequestParam(defaultValue = "50") int limit) {
        return detectionAnalyticsService.timeline(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/detect/mitre")
    public Map<String, Object> mitre(@RequestParam(defaultValue = "25") int limit) {
        return detectionAnalyticsService.mitreMap(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/detect/path-evidence")
    public Map<String, Object> pathEvidence(@RequestParam(defaultValue = "15") int limit) {
        return detectPathOpsService.pathEvidence(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/detect/owner-coverage")
    public Map<String, Object> ownerCoverage() {
        return detectPathOpsService.ownerCoverage(AuthContext.tenantId());
    }

    @GetMapping("/detect/toxic-scoreboard")
    public Map<String, Object> toxicScoreboard(@RequestParam(defaultValue = "25") int limit) {
        return detectPathOpsService.toxicScoreboard(CnappQueryLimits.clampDigest(limit), AuthContext.tenantId());
    }

    @GetMapping("/detect/sensor-drift")
    public Map<String, Object> sensorDrift(@RequestParam(defaultValue = "25") int limit) {
        return detectPathOpsService.sensorVersionDrift(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/detect/campaigns")
    public Map<String, Object> campaigns(@RequestParam(defaultValue = "25") int limit) {
        return detectRemediationService.listCampaigns(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @PostMapping("/detect/campaigns")
    public Map<String, Object> createCampaign(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return detectRemediationService.createCampaign(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    @PostMapping("/detect/campaigns/{id}")
    public Map<String, Object> updateCampaign(@PathVariable UUID id,
                                              @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return detectRemediationService.updateCampaign(id, body == null ? Map.of() : body, AuthContext.tenantId());
    }

    @GetMapping("/detect/unused-entitlements")
    public Map<String, Object> unusedEntitlements(@RequestParam(defaultValue = "25") int limit) {
        return detectRemediationService.unusedEntitlementBurnDown(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/detect/image-fanout")
    public Map<String, Object> imageFanOut(@RequestParam(defaultValue = "25") int limit) {
        return detectRemediationService.imageCveFanOut(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/digest/daily")
    public Map<String, Object> dailyDigest() {
        return dailyDigestService.daily(AuthContext.tenantId());
    }

    @GetMapping("/detect/continuous/status")
    public Map<String, Object> detectContinuousStatus() {
        return continuousDetectService.status();
    }

    @PostMapping("/detect/continuous/run")
    public Map<String, Object> detectContinuousRun() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return continuousDetectService.runOnce(AuthContext.tenantId());
    }
}
