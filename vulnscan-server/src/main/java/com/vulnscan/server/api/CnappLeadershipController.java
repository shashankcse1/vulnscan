package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.cnapp.CnappQueryLimits;
import com.vulnscan.engine.cnapp.LeadershipDepthService;
import com.vulnscan.engine.cnapp.LeadershipScorecardService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 27 Leadership Scorecard + Wave 28 Leaders Depth APIs. */
@RestController
@RequestMapping("/api/v1/cnapp/leadership")
public class CnappLeadershipController {

    private final LeadershipScorecardService leadership;
    private final LeadershipDepthService depth;

    public CnappLeadershipController(LeadershipScorecardService leadership,
                                     LeadershipDepthService depth) {
        this.leadership = leadership;
        this.depth = depth;
    }

    @GetMapping("/brief")
    public Map<String, Object> brief() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return leadership.brief(AuthContext.tenantId());
    }

    @GetMapping("/scorecard")
    public Map<String, Object> scorecard() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return leadership.scorecard(AuthContext.tenantId());
    }

    @GetMapping("/coverage-completeness")
    public Map<String, Object> coverageCompleteness() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return leadership.coverageCompleteness(AuthContext.tenantId());
    }

    @GetMapping("/risk-priorities")
    public Map<String, Object> riskPriorities(@RequestParam(defaultValue = "10") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        int cap = CnappQueryLimits.clamp(limit);
        Map<String, Object> base = new LinkedHashMap<>(
                leadership.riskPriorities(cap, AuthContext.tenantId()));
        base.put("businessContext", depth.businessContextRisk(cap, AuthContext.tenantId()));
        return base;
    }

    @GetMapping("/attack-path-summary")
    public Map<String, Object> attackPathSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return leadership.attackPathSummary(AuthContext.tenantId());
    }

    @GetMapping("/compliance-maturity")
    public Map<String, Object> complianceMaturity() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return leadership.complianceMaturity(AuthContext.tenantId());
    }

    @GetMapping("/board-pack")
    public Map<String, Object> boardPack() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return depth.enrichedBoardPack(AuthContext.tenantId());
    }

    @GetMapping("/honest-gaps")
    public Map<String, Object> honestGaps() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return leadership.honestGaps();
    }

    // --- Wave 28 Leaders Depth ---

    @GetMapping("/depth-brief")
    public Map<String, Object> depthBrief() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return depth.depthBrief(AuthContext.tenantId());
    }

    @GetMapping("/business-context-risk")
    public Map<String, Object> businessContextRisk(@RequestParam(defaultValue = "10") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return depth.businessContextRisk(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @PostMapping("/scorecard/snapshot")
    public Map<String, Object> snapshotScorecard() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return depth.snapshotScorecard(AuthContext.tenantId());
    }

    @GetMapping("/scorecard/trends")
    public Map<String, Object> scorecardTrends(@RequestParam(defaultValue = "30") int days) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return depth.scorecardTrends(days, AuthContext.tenantId());
    }

    @GetMapping("/code-cloud-runtime")
    public Map<String, Object> codeCloudRuntime() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return depth.codeCloudRuntime(AuthContext.tenantId());
    }

    @GetMapping("/evidence-pack")
    public Map<String, Object> evidencePack() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return depth.evidencePack(AuthContext.tenantId());
    }

    @GetMapping("/platform-completeness")
    public Map<String, Object> platformCompleteness() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return depth.platformCompleteness(AuthContext.tenantId());
    }
}
