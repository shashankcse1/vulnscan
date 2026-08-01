package com.vulnscan.engine.service;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Coverage is derived from AGENT_GAP / ZERO_TRUST findings on a completed scan.
 * Required baseline agents (Falco, OTel) are counted only when the scan produced
 * AGENT_MISSING or AGENT_OK signals — never a fabricated percentage for unrelated scans.
 */
@Service
public class CoverageService {

    private static final int REQUIRED_BASELINE_AGENTS = 2; // Falco + OTel collector

    private final FindingRepository findingRepository;
    private final ScanJobRepository scanJobRepository;

    public CoverageService(FindingRepository findingRepository, ScanJobRepository scanJobRepository) {
        this.findingRepository = findingRepository;
        this.scanJobRepository = scanJobRepository;
    }

    public Map<String, Object> coverage(UUID scanId) {
        ScanJobEntity job = scanJobRepository.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
        List<FindingEntity> findings = findingRepository.findByScanJobId(scanId);

        Map<String, Long> gaps = new HashMap<>();
        Map<String, Long> issues = new HashMap<>();
        long missing = 0, unhealthy = 0, outdated = 0, misconfigured = 0, insecure = 0, ai = 0, unprotected = 0, ok = 0;
        for (FindingEntity f : findings) {
            if (f.getCategory() != FindingCategory.AGENT_GAP && f.getCategory() != FindingCategory.ZERO_TRUST) {
                continue;
            }
            String sub = f.getSubCategory() == null ? "" : f.getSubCategory();
            switch (sub) {
                case "AGENT_MISSING" -> missing++;
                case "AGENT_UNHEALTHY" -> unhealthy++;
                case "AGENT_OUTDATED" -> outdated++;
                case "AGENT_MISCONFIGURED" -> misconfigured++;
                case "AGENT_INSECURE" -> insecure++;
                case "AI_AGENT_POSTURE" -> ai++;
                case "ZT_UNPROTECTED_API" -> unprotected++;
                case "AGENT_OK" -> ok++;
                default -> {
                }
            }
        }
        gaps.put("missing", missing);
        gaps.put("unprotectedApis", unprotected);
        issues.put("unhealthy", unhealthy);
        issues.put("outdated", outdated);
        issues.put("misconfigured", misconfigured);
        issues.put("insecure", insecure);
        issues.put("aiPosture", ai);

        boolean agentScan = job.getTargetType() == ScanTargetType.AGENT_GAP
                || findings.stream().anyMatch(f -> f.getCategory() == FindingCategory.AGENT_GAP);
        Double coveredPercent = null;
        String coverageBasis = "unavailable";
        if (agentScan && (missing + ok) > 0) {
            int present = (int) Math.max(0, REQUIRED_BASELINE_AGENTS - missing);
            present = Math.min(REQUIRED_BASELINE_AGENTS, present + (int) Math.min(ok, REQUIRED_BASELINE_AGENTS));
            // Prefer: required - missing, clamped
            present = Math.max(0, REQUIRED_BASELINE_AGENTS - (int) missing);
            coveredPercent = (present * 100.0) / REQUIRED_BASELINE_AGENTS;
            coverageBasis = "baseline-agents:" + REQUIRED_BASELINE_AGENTS;
        }

        Map<String, Object> out = new HashMap<>();
        out.put("scanId", scanId.toString());
        out.put("targetType", job.getTargetType().name());
        out.put("coverageBasis", coverageBasis);
        out.put("nodesCoveredPercent", coveredPercent);
        out.put("requiredBaselineAgents", REQUIRED_BASELINE_AGENTS);
        out.put("gaps", gaps);
        out.put("issues", issues);
        out.put("agentGapFindings", findings.stream().filter(f -> f.getCategory() == FindingCategory.AGENT_GAP).count());
        out.put("zeroTrustFindings", findings.stream().filter(f -> f.getCategory() == FindingCategory.ZERO_TRUST).count());
        return out;
    }
}
