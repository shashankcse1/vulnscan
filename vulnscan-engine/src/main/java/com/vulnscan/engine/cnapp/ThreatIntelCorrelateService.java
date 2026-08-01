package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.EdrIocEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrIocRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Falcon Intel-inspired IOC correlation against inventory hosts, asset metadata, and findings.
 * Matches synced EDR IOCs to local graph — not Falcon Threat Graph / commercial intel feed.
 */
@Service
public class ThreatIntelCorrelateService {

    private final EdrIocRepository iocRepository;
    private final CloudAssetRepository assetRepository;
    private final EdrAgentRepository agentRepository;
    private final FindingRepository findingRepository;

    public ThreatIntelCorrelateService(EdrIocRepository iocRepository,
                                       CloudAssetRepository assetRepository,
                                       EdrAgentRepository agentRepository,
                                       FindingRepository findingRepository) {
        this.iocRepository = iocRepository;
        this.assetRepository = assetRepository;
        this.agentRepository = agentRepository;
        this.findingRepository = findingRepository;
    }

    public Map<String, Object> matches(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        List<EdrIocEntity> iocs = iocRepository.findTop200ByOrderByCreatedAtDesc();
        List<CloudAssetEntity> assets = tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
        List<EdrAgentEntity> agents = agentRepository.findAll();
        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);

        List<Map<String, Object>> hits = new ArrayList<>();
        int hostHits = 0;
        int assetHits = 0;
        int findingHits = 0;

        for (EdrIocEntity ioc : iocs) {
            String value = ioc.getValue() == null ? "" : ioc.getValue().trim();
            if (value.isBlank() || value.length() < 4) continue;
            String needle = value.toLowerCase(Locale.ROOT);

            for (EdrAgentEntity agent : agents) {
                if (hits.size() >= cap) break;
                String host = agent.getHostname() == null ? "" : agent.getHostname().toLowerCase(Locale.ROOT);
                String ext = agent.getExternalId() == null ? "" : agent.getExternalId().toLowerCase(Locale.ROOT);
                boolean hostHit = (!host.isBlank() && (host.contains(needle) || needle.contains(host)))
                        || (!ext.isBlank() && ext.contains(needle));
                if (!hostHit) continue;
                hostHits++;
                hits.add(matchRow(ioc, "HOST", agent.getId().toString(),
                        agent.getHostname(), "EDR agent hostname/externalId matched IOC"));
            }

            for (CloudAssetEntity a : assets) {
                if (hits.size() >= cap) break;
                String blob = blob(a);
                if (!blob.contains(needle)) continue;
                assetHits++;
                hits.add(matchRow(ioc, "ASSET", a.getId().toString(), a.getName(),
                        "Cloud asset name/metadata matched IOC"));
            }

            for (FindingEntity f : findings) {
                if (hits.size() >= cap) break;
                String loc = f.getLocation() == null ? "" : f.getLocation().toLowerCase(Locale.ROOT);
                String title = f.getTitle() == null ? "" : f.getTitle().toLowerCase(Locale.ROOT);
                String pkg = f.getPackageName() == null ? "" : f.getPackageName().toLowerCase(Locale.ROOT);
                if (!(loc.contains(needle) || title.contains(needle) || pkg.contains(needle))) continue;
                findingHits++;
                hits.add(matchRow(ioc, "FINDING", f.getId().toString(), f.getTitle(),
                        "Finding location/title/package matched IOC"));
            }
            if (hits.size() >= cap) break;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("iocCount", iocs.size());
        out.put("hostHits", hostHits);
        out.put("assetHits", assetHits);
        out.put("findingHits", findingHits);
        out.put("matches", hits);
        out.put("count", hits.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "IOC↔inventory/host/finding string correlation from synced EDR IOCs");
        return out;
    }

    private static Map<String, Object> matchRow(EdrIocEntity ioc, String targetType, String targetId,
                                                String targetName, String reason) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("iocId", ioc.getId().toString());
        row.put("iocType", ioc.getIocType());
        row.put("iocValue", ioc.getValue());
        row.put("iocSeverity", ioc.getSeverity());
        row.put("provider", ioc.getProvider());
        row.put("action", ioc.getAction());
        row.put("targetType", targetType);
        row.put("targetId", targetId);
        row.put("targetName", targetName);
        row.put("reason", reason);
        row.put("severity", ioc.getSeverity() == null ? "MEDIUM" : ioc.getSeverity());
        return row;
    }

    private static String blob(CloudAssetEntity a) {
        return ((a.getName() == null ? "" : a.getName()) + " "
                + (a.getExternalId() == null ? "" : a.getExternalId()) + " "
                + (a.getMetadataJson() == null ? "" : a.getMetadataJson()) + " "
                + (a.getTagsJson() == null ? "" : a.getTagsJson())).toLowerCase(Locale.ROOT);
    }
}
