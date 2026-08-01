package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.baseline.BaselineDriftService;
import com.vulnscan.engine.baseline.BaselineService;
import com.vulnscan.engine.notify.NotificationChannelService;
import com.vulnscan.engine.policy.GateHistoryService;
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
 * Wave 34 — OSS CI leadership: Sonar baselines, notification channels, digests.
 * Wave 58 — quality gate history + baseline drift alerts.
 */
@RestController
@RequestMapping("/api/v1")
public class OssCiController {

    private final BaselineService baselineService;
    private final BaselineDriftService baselineDriftService;
    private final GateHistoryService gateHistoryService;
    private final NotificationChannelService notificationChannelService;

    public OssCiController(BaselineService baselineService,
                           BaselineDriftService baselineDriftService,
                           GateHistoryService gateHistoryService,
                           NotificationChannelService notificationChannelService) {
        this.baselineService = baselineService;
        this.baselineDriftService = baselineDriftService;
        this.gateHistoryService = gateHistoryService;
        this.notificationChannelService = notificationChannelService;
    }

    // --- Baselines ---

    @GetMapping("/applications/{id}/baselines")
    public List<Map<String, Object>> listBaselines(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return baselineService.list(id);
    }

    @PostMapping("/applications/{id}/baselines")
    public Map<String, Object> lockBaseline(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        UUID scanId = UUID.fromString(String.valueOf(body.get("scanId")));
        String name = body.get("name") == null ? null : String.valueOf(body.get("name"));
        return baselineService.lock(id, scanId, name, AuthContext.subject(), AuthContext.tenantId());
    }

    @GetMapping("/baselines/{id}/compare")
    public Map<String, Object> compareBaseline(@PathVariable UUID id, @RequestParam UUID scanId) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return baselineService.compare(id, scanId);
    }

    // --- Wave 58: quality gate history ---

    @PostMapping("/scans/{id}/gate/evaluations")
    public Map<String, Object> recordGateEvaluation(@PathVariable UUID id,
                                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> b = body == null ? Map.of() : body;
        String policy = b.get("policy") == null ? "release" : String.valueOf(b.get("policy"));
        UUID applicationId = null;
        if (b.get("applicationId") != null && !String.valueOf(b.get("applicationId")).isBlank()) {
            applicationId = UUID.fromString(String.valueOf(b.get("applicationId")));
        }
        Boolean blockUnsigned = null;
        if (b.get("blockUnsignedImages") != null) {
            blockUnsigned = Boolean.parseBoolean(String.valueOf(b.get("blockUnsignedImages")));
        }
        return gateHistoryService.record(id, policy, applicationId, blockUnsigned,
                AuthContext.subject(), AuthContext.tenantId());
    }

    @GetMapping("/scans/{id}/gate/history")
    public Map<String, Object> scanGateHistory(@PathVariable UUID id,
                                               @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scanId", id.toString());
        out.put("evaluations", gateHistoryService.historyForScan(id, limit));
        out.put("cue", "Per-scan quality gate evaluation history");
        return out;
    }

    @GetMapping("/applications/{id}/gate-history")
    public Map<String, Object> appGateHistory(@PathVariable UUID id,
                                              @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", id.toString());
        out.put("evaluations", gateHistoryService.historyForApplication(id, limit));
        out.put("summary", gateHistoryService.summary(id));
        out.put("cue", "Application quality gate history (Sonar-style)");
        return out;
    }

    @GetMapping("/applications/{id}/gate-history/summary")
    public Map<String, Object> appGateSummary(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return gateHistoryService.summary(id);
    }

    // --- Wave 58: baseline drift alerts ---

    @GetMapping("/applications/{id}/baseline-drift")
    public Map<String, Object> baselineDrift(@PathVariable UUID id,
                                             @RequestParam UUID scanId,
                                             @RequestParam(required = false) UUID baselineId) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return baselineDriftService.drift(id, scanId, baselineId);
    }

    @GetMapping("/applications/{id}/baseline-drift/summary")
    public Map<String, Object> baselineDriftSummary(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return baselineDriftService.summary(id);
    }

    @GetMapping("/applications/{id}/baseline-drift/alerts")
    public Map<String, Object> getDriftAlert(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return baselineDriftService.getAlert(id);
    }

    @PutMapping("/applications/{id}/baseline-drift/alerts")
    public Map<String, Object> upsertDriftAlert(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return baselineDriftService.upsertAlert(id, body, AuthContext.subject(), AuthContext.tenantId());
    }

    @PostMapping("/applications/{id}/baseline-drift/check")
    public Map<String, Object> checkDrift(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        if (body == null || body.get("scanId") == null) {
            throw new IllegalArgumentException("scanId is required");
        }
        UUID scanId = UUID.fromString(String.valueOf(body.get("scanId")));
        boolean dryRun = body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        return baselineDriftService.check(id, scanId, dryRun, AuthContext.subject(), AuthContext.tenantId());
    }

    // --- Notification channels ---

    @GetMapping("/notification-channels")
    public List<Map<String, Object>> listChannels() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return notificationChannelService.list(AuthContext.tenantId());
    }

    @PostMapping("/notification-channels")
    public Map<String, Object> createChannel(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return notificationChannelService.create(body, AuthContext.tenantId(), AuthContext.subject());
    }

    @DeleteMapping("/notification-channels/{id}")
    public Map<String, Object> deleteChannel(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return notificationChannelService.delete(id, AuthContext.subject());
    }

    @PutMapping("/notification-channels/{id}/events")
    public Map<String, Object> setEvents(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return notificationChannelService.setEvents(id, body);
    }

    @PostMapping("/digests/run")
    public Map<String, Object> runDigest(@RequestParam(defaultValue = "daily") String kind,
                                         @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> digest = body == null ? new LinkedHashMap<>() : new LinkedHashMap<>(body);
        digest.putIfAbsent("title", "VulnScan " + kind + " digest");
        return notificationChannelService.runDigest(kind, digest);
    }
}
