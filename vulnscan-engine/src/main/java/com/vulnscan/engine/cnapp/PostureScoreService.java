package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Wiz-style Security Score: composite 0–100 posture from exposure, agent coverage,
 * critical findings, and KEV presence. Control-plane cue — not Wiz SaaS scoring.
 */
@Service
public class PostureScoreService {

    private final CloudAssetRepository assetRepository;
    private final EdrAgentRepository agentRepository;
    private final FindingRepository findingRepository;

    public PostureScoreService(CloudAssetRepository assetRepository,
                               EdrAgentRepository agentRepository,
                               FindingRepository findingRepository) {
        this.assetRepository = assetRepository;
        this.agentRepository = agentRepository;
        this.findingRepository = findingRepository;
    }

    public Map<String, Object> score(UUID tenantId) {
        List<CloudAssetEntity> assets = loadAssets(tenantId);
        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        Set<String> agentHosts = agentRepository.findAll().stream()
                .map(EdrAgentEntity::getHostname)
                .filter(h -> h != null && !h.isBlank())
                .map(h -> h.toLowerCase(Locale.ROOT).trim())
                .collect(Collectors.toSet());

        int compute = 0;
        int publicCompute = 0;
        int agentedPublic = 0;
        int publicAssets = 0;
        for (CloudAssetEntity a : assets) {
            if (a.isPublicExposure()) publicAssets++;
            if (!isCompute(a.getAssetType())) continue;
            compute++;
            if (a.isPublicExposure()) {
                publicCompute++;
                String host = hostname(a);
                if (!host.isBlank() && agentHosts.contains(host)) agentedPublic++;
            }
        }

        int openCrit = 0;
        int openHigh = 0;
        int kevOpen = 0;
        int openSampled = 0;
        for (FindingEntity f : findings) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            openSampled++;
            if (f.getSeverity() == Severity.CRITICAL) openCrit++;
            else if (f.getSeverity() == Severity.HIGH) openHigh++;
            if (f.isKev()) kevOpen++;
        }

        double exposureFactor = publicCompute == 0 ? 1.0
                : (double) agentedPublic / publicCompute;
        double findingPenalty = Math.min(40, openCrit * 6 + openHigh * 2 + kevOpen * 8);
        double coverageBonus = compute == 0 ? 10 : 20 * exposureFactor;
        double publicPenalty = Math.min(25, publicAssets * 1.5);
        int score = (int) Math.max(0, Math.min(100, Math.round(100 - findingPenalty - publicPenalty + coverageBonus - 20)));

        String grade = score >= 85 ? "A" : score >= 70 ? "B" : score >= 55 ? "C" : score >= 40 ? "D" : "F";
        List<Map<String, Object>> drivers = new ArrayList<>();
        if (openCrit > 0) drivers.add(driver("OPEN_CRITICAL", openCrit + " open critical findings", -openCrit * 6));
        if (kevOpen > 0) drivers.add(driver("KEV", kevOpen + " KEV vulnerabilities open", -kevOpen * 8));
        if (publicCompute > agentedPublic) {
            drivers.add(driver("BARE_PUBLIC",
                    (publicCompute - agentedPublic) + " public compute without EDR", -15));
        }
        if (publicAssets > 0) drivers.add(driver("PUBLIC_ASSETS", publicAssets + " internet-facing assets", -(int) publicPenalty));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("score", score);
        out.put("grade", grade);
        out.put("compute", compute);
        out.put("publicCompute", publicCompute);
        out.put("agentedPublicCompute", agentedPublic);
        out.put("publicAssets", publicAssets);
        out.put("openCritical", openCrit);
        out.put("openHigh", openHigh);
        out.put("kevOpen", kevOpen);
        out.put("openSampled", openSampled);
        out.put("drivers", drivers);
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "Wiz-inspired security score over inventory + findings + EDR coverage (not SaaS parity)");
        return out;
    }

    private static Map<String, Object> driver(String code, String label, int impact) {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("code", code);
        d.put("label", label);
        d.put("impact", impact);
        return d;
    }

    private List<CloudAssetEntity> loadAssets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }

    private static boolean isCompute(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        return t.contains("ec2") || t.contains("instance") || t.contains("vm")
                || t.contains("gce") || t.contains("compute") || t.contains("node")
                || t.contains("ecs") || t.contains("eks") || t.contains("aks") || t.contains("gke");
    }

    private static String hostname(CloudAssetEntity a) {
        String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
        int idx = meta.indexOf("\"hostname\"");
        if (idx >= 0) {
            int colon = meta.indexOf(':', idx);
            int q1 = meta.indexOf('"', colon + 1);
            int q2 = q1 >= 0 ? meta.indexOf('"', q1 + 1) : -1;
            if (q1 >= 0 && q2 > q1) return meta.substring(q1 + 1, q2).trim();
        }
        return a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT).trim();
    }
}
