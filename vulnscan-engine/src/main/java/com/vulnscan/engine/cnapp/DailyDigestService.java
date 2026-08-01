package com.vulnscan.engine.cnapp;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 7 #10 — CISO daily digest JSON (email-ready payload). Aggregates detect/path/fix cues.
 */
@Service
public class DailyDigestService {

    private final DetectionAnalyticsService detectionAnalyticsService;
    private final DetectPathOpsService detectPathOpsService;
    private final DetectRemediationService detectRemediationService;
    private final PostureScoreService postureScoreService;

    public DailyDigestService(DetectionAnalyticsService detectionAnalyticsService,
                              DetectPathOpsService detectPathOpsService,
                              DetectRemediationService detectRemediationService,
                              PostureScoreService postureScoreService) {
        this.detectionAnalyticsService = detectionAnalyticsService;
        this.detectPathOpsService = detectPathOpsService;
        this.detectRemediationService = detectRemediationService;
        this.postureScoreService = postureScoreService;
    }

    public Map<String, Object> daily(UUID tenantId) {
        LocalDate day = LocalDate.now(ZoneOffset.UTC);
        Map<String, Object> score = postureScoreService.score(tenantId);
        Map<String, Object> timeline = detectionAnalyticsService.timeline(10, tenantId);
        Map<String, Object> mitre = detectionAnalyticsService.mitreMap(5, tenantId);
        Map<String, Object> paths = detectPathOpsService.pathEvidence(5, tenantId);
        Map<String, Object> owners = detectPathOpsService.ownerCoverage(tenantId);
        Map<String, Object> toxic = detectPathOpsService.toxicScoreboard(5, tenantId);
        Map<String, Object> drift = detectPathOpsService.sensorVersionDrift(5, tenantId);
        Map<String, Object> campaigns = detectRemediationService.listCampaigns(5, tenantId);
        Map<String, Object> unused = detectRemediationService.unusedEntitlementBurnDown(5, tenantId);
        Map<String, Object> images = detectRemediationService.imageCveFanOut(5, tenantId);

        List<Map<String, Object>> headlines = new ArrayList<>();
        headlines.add(h("POSTURE", "Score " + score.get("score") + " (" + score.get("grade") + ")"));
        headlines.add(h("DETECT", timeline.get("count") + " timeline events; MITRE "
                + mitre.get("coveragePercent") + "% tactics covered"));
        headlines.add(h("PATHS", paths.get("count") + " evidenced attack paths"));
        headlines.add(h("TOXIC", toxic.get("count") + " scoreboard rows; KEV/public "
                + toxic.get("kevPublicOrCritical")));
        headlines.add(h("OWNERS", owners.get("coveragePercent") + "% assets owned; "
                + owners.get("publicUnowned") + " public unowned"));
        headlines.add(h("SENSORS", drift.get("behindMedian") + " agents behind median "
                + drift.get("medianVersion")));
        headlines.add(h("FIX", campaigns.get("suggestedCount") + " suggested campaigns; "
                + campaigns.get("activeCount") + " active"));
        headlines.add(h("IDENTITY", unused.get("unusedAdmin") + " unused admin identities"));
        headlines.add(h("IMAGES", images.get("fanOutCount") + " vulnerable image→workload fan-outs"));

        List<String> actions = new ArrayList<>();
        if (num(toxic.get("kevPublicOrCritical")) > 0) {
            actions.add("Triage KEV/public critical findings on the toxic scoreboard first.");
        }
        if (num(owners.get("publicUnowned")) > 0) {
            actions.add("Assign owners to public unowned assets.");
        }
        if (num(drift.get("behindMedian")) > 0) {
            actions.add("Upgrade EDR sensors behind the median version.");
        }
        if (num(unused.get("unusedAdmin")) > 0) {
            actions.add("Revoke unused admin-equivalent identities.");
        }
        if (num(images.get("fanOutCount")) > 0) {
            actions.add("Rebuild/redeploy workloads on vulnerable image digests.");
        }
        if (actions.isEmpty()) {
            actions.add("Maintain continuous inventory enrich + EDR sync; re-check Detect tomorrow.");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("date", day.toString());
        out.put("generatedAt", Instant.now().toString());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("subject", "VulnScan daily digest " + day + " — score " + score.get("score"));
        out.put("headlines", headlines);
        out.put("actions", actions);
        out.put("postureScore", score.get("score"));
        out.put("grade", score.get("grade"));
        // LinkedHashMap (not Map.of) — sensor drift medianVersion may be null with no agents.
        Map<String, Object> sections = new LinkedHashMap<>();
        sections.put("timeline", section("count", timeline.get("count"), "bySource", timeline.get("bySource")));
        sections.put("mitre", section("coveragePercent", mitre.get("coveragePercent"),
                "coveredTactics", mitre.get("coveredTactics")));
        sections.put("pathEvidence", section("count", paths.get("count")));
        sections.put("ownerCoverage", section("coveragePercent", owners.get("coveragePercent"),
                "publicUnowned", owners.get("publicUnowned")));
        sections.put("toxicScoreboard", section("count", toxic.get("count"),
                "kevPublicOrCritical", toxic.get("kevPublicOrCritical")));
        sections.put("sensorDrift", section("behindMedian", drift.get("behindMedian"),
                "medianVersion", drift.get("medianVersion")));
        sections.put("campaigns", section("suggested", campaigns.get("suggestedCount"),
                "active", campaigns.get("activeCount")));
        sections.put("unusedEntitlements", section("unusedAdmin", unused.get("unusedAdmin")));
        sections.put("imageFanOut", section("fanOutCount", images.get("fanOutCount")));
        out.put("sections", sections);
        out.put("cue", "CISO daily digest — Wave 7 Detection→Path→Fix rollup (JSON; wire to email/webhook separately)");
        return out;
    }

    private static Map<String, Object> section(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            m.put(String.valueOf(kv[i]), kv[i + 1]);
        }
        return m;
    }

    private static Map<String, Object> h(String area, String text) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("area", area);
        m.put("text", text);
        return m;
    }

    private static int num(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
