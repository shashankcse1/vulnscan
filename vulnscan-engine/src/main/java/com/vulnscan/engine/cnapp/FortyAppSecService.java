package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Wave 19 Forty Pack — AppSec / supply-chain cues (21–30).
 */
@Service
public class FortyAppSecService {

    private final FindingRepository findingRepository;
    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final SbomRepository sbomRepository;
    private final RemediationCampaignRepository campaignRepository;

    public FortyAppSecService(FindingRepository findingRepository,
                              CloudAssetRepository assetRepository,
                              CloudAssetEdgeRepository edgeRepository,
                              SbomRepository sbomRepository,
                              RemediationCampaignRepository campaignRepository) {
        this.findingRepository = findingRepository;
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.sbomRepository = sbomRepository;
        this.campaignRepository = campaignRepository;
    }

    /** 21) Secrets with public exposure. */
    public Map<String, Object> publicSecrets(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            boolean secret = f.getCategory() == FindingCategory.SECRET
                    || FortyPackSupport.fblob(f).contains("secret")
                    || FortyPackSupport.fblob(f).contains("credential");
            if (!secret) continue;
            boolean pub = f.getExposure() != null && f.getExposure().name().contains("PUBLIC");
            if (!pub && !FortyPackSupport.fblob(f).contains("public")) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("severity", "CRITICAL");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Open SECRET findings with PUBLIC exposure — rotate immediately");
    }

    /** 22) Dependency confusion package-name cues. */
    public Map<String, Object> dependencyConfusion(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String blob = FortyPackSupport.fblob(f);
            String pkg = f.getPackageName() == null ? "" : f.getPackageName().toLowerCase(Locale.ROOT);
            boolean cue = blob.contains("confusion") || blob.contains("typosquat")
                    || blob.contains("namespace") || pkg.contains("internal-")
                    || (f.getCategory() == FindingCategory.MALICIOUS_PACKAGE)
                    || (f.getCategory() == FindingCategory.SCA && blob.contains("scope"));
            if (!cue) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("severity", "HIGH");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Dependency-confusion / typosquat cues from SCA/malicious findings");
    }

    /** 23) Unsigned / unscanned image digests in use. */
    public Map<String, Object> unsignedImages(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Set<String> sbomDigests = sbomRepository.findAll().stream()
                .map(SbomEntity::getImageDigest)
                .filter(d -> d != null && !d.isBlank())
                .map(d -> d.toLowerCase(Locale.ROOT))
                .collect(Collectors.toSet());
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "image", "ecr", "acr", "artifact", "container", "digest")) {
                if (!FortyPackSupport.metaHas(a, "imagedigest", "sha256:", "uses-image")) continue;
            }
            String dig = extractDigest(FortyPackSupport.blob(a));
            boolean unsigned = FortyPackSupport.metaHas(a, "unsigned", "cosign\":false", "signature\":null")
                    || (!FortyPackSupport.metaHas(a, "signed\":true", "cosign\":true") && dig != null);
            boolean unscanned = dig != null && !sbomDigests.contains(dig) && !sbomDigests.contains("sha256:" + dig);
            if (!(unsigned || unscanned)) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("digest", dig);
            row.put("unsigned", unsigned);
            row.put("unscanned", unscanned);
            row.put("severity", unsigned ? "HIGH" : "MEDIUM");
            items.add(row);
        }
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (!rel.contains("uses-image") && !rel.contains("built-as")) continue;
            // already covered via assets; skip if full
            if (items.size() >= cap) break;
        }
        return FortyPackSupport.out(items, tenantId,
                "Unsigned or SBOM-missing image digests in inventory — supply-chain cue");
    }

    /** 24) SBOM missing for deployed images. */
    public Map<String, Object> missingSboms(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Set<String> digests = new HashSet<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (rel.contains("uses-image") || rel.contains("sha256:")) {
                digests.add(rel);
            }
        }
        Set<String> have = sbomRepository.findAll().stream()
                .map(SbomEntity::getImageDigest)
                .filter(d -> d != null && !d.isBlank())
                .map(String::toLowerCase)
                .collect(Collectors.toSet());
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            String dig = extractDigest(FortyPackSupport.blob(a) + " " + String.join(" ", digests));
            if (dig == null) {
                if (!FortyPackSupport.typeHas(a, "image", "ecr", "acr") && !FortyPackSupport.metaHas(a, "sha256:")) {
                    continue;
                }
                dig = extractDigest(FortyPackSupport.blob(a));
            }
            if (dig == null) continue;
            if (have.contains(dig) || have.contains("sha256:" + dig)) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("digest", dig);
            row.put("severity", "MEDIUM");
            row.put("reason", "deployed/image asset without SBOM row");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Deployed images without SBOM records — generate via Syft/registry scan");
    }

    /** 25) Reachable + KEV without ticket. */
    public Map<String, Object> reachableKevNoTicket(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            if (!f.isKev()) continue;
            String tags = f.getComplianceTags() == null ? "" : f.getComplianceTags().toUpperCase(Locale.ROOT);
            boolean reachable = tags.contains("REACHABLE")
                    || (f.getSubCategory() != null && f.getSubCategory().toUpperCase(Locale.ROOT).contains("REACHABLE"));
            if (!reachable && f.getExposure() != Exposure.PUBLIC) {
                if (f.getSeverity() != Severity.CRITICAL) continue;
            }
            String rem = f.getRemediation() == null ? "" : f.getRemediation();
            if (rem.toLowerCase(Locale.ROOT).contains("ticket ")) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("severity", "CRITICAL");
            row.put("reason", "KEV without ticket reference");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Open KEV/reachable findings lacking ticket linkage in remediation text");
    }

    /** 26) License policy violations. */
    public Map<String, Object> licenseViolations(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            if (f.getCategory() != FindingCategory.LICENSE
                    && !FortyPackSupport.fblob(f).contains("license")
                    && !FortyPackSupport.fblob(f).contains("gpl")
                    && !FortyPackSupport.fblob(f).contains("agpl")) continue;
            if (items.size() >= cap) continue;
            items.add(FortyPackSupport.baseFinding(f));
        }
        return FortyPackSupport.out(items, tenantId,
                "Open LICENSE policy findings — review for redistribution risk");
    }

    /** 27) IaC failed checks without owner. */
    public Map<String, Object> iacWithoutOwner(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String blob = FortyPackSupport.fblob(f);
            boolean iac = f.getCategory() == FindingCategory.MISCONFIG
                    || blob.contains("terraform") || blob.contains("cloudformation")
                    || blob.contains("checkov") || blob.contains("iac") || blob.contains("kubernetes");
            if (!iac) continue;
            if (f.getAssignee() != null && !f.getAssignee().isBlank()) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("severity", f.getSeverity() == Severity.CRITICAL ? "HIGH" : "MEDIUM");
            row.put("reason", "IaC/misconfig finding without assignee");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "IaC/misconfig findings without owner — assign before merge");
    }

    /** 28) High SAST on assets correlated to public surface. */
    public Map<String, Object> publicSastHotspots(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        boolean anyPublic = assets(tenantId).stream().anyMatch(CloudAssetEntity::isPublicExposure);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            if (f.getCategory() != FindingCategory.SAST && f.getCategory() != FindingCategory.DAST) continue;
            if (f.getSeverity() != Severity.CRITICAL && f.getSeverity() != Severity.HIGH) continue;
            boolean pub = (f.getExposure() != null && f.getExposure().name().contains("PUBLIC"))
                    || anyPublic && FortyPackSupport.fblob(f).contains("api");
            if (!pub && f.getExposure() != Exposure.PUBLIC) {
                continue;
            }
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("severity", "HIGH");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "High/Critical SAST/DAST with public exposure — prioritize API hardening");
    }

    /** 29) Mobile / firmware findings backlog. */
    public Map<String, Object> mobileFirmwareBacklog(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String blob = FortyPackSupport.fblob(f);
            if (!(blob.contains("mobile") || blob.contains("android") || blob.contains("ios")
                    || blob.contains("firmware") || blob.contains("iot") || blob.contains("apk")
                    || blob.contains("ipa"))) continue;
            if (items.size() >= cap) continue;
            items.add(FortyPackSupport.baseFinding(f));
        }
        return FortyPackSupport.out(items, tenantId,
                "Open mobile/firmware finding backlog — niche AppSec queue");
    }

    /** 30) IAST hotspots without fix campaign. */
    public Map<String, Object> iastWithoutCampaign(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Set<String> campaignText = campaignRepository.findAll().stream()
                .map(c -> ((c.getTitle() == null ? "" : c.getTitle()) + " "
                        + (c.getCampaignKey() == null ? "" : c.getCampaignKey()) + " "
                        + (c.getFindingIdsJson() == null ? "" : c.getFindingIdsJson())).toLowerCase(Locale.ROOT))
                .collect(Collectors.toSet());
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String blob = FortyPackSupport.fblob(f);
            boolean iast = blob.contains("iast") || blob.contains("rasp") || blob.contains("runtime app")
                    || (f.getSubCategory() != null && f.getSubCategory().toUpperCase(Locale.ROOT).contains("IAST"));
            if (!iast) continue;
            String id = f.getId().toString();
            boolean covered = campaignText.stream().anyMatch(t -> t.contains(id) || t.contains("iast"));
            if (covered) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("reason", "IAST hotspot without remediation campaign");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "IAST/RASP findings not linked to a campaign — create Detect campaign");
    }

    private static String extractDigest(String blob) {
        if (blob == null) return null;
        int i = blob.indexOf("sha256:");
        if (i < 0) return null;
        int end = Math.min(blob.length(), i + 7 + 64);
        String d = blob.substring(i, end).replaceAll("[^a-f0-9:]", "");
        return d.length() > 10 ? d : null;
    }

    private List<FindingEntity> findings(UUID tenantId) {
        return tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }
}
