package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.tenant.TenantAssets;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Code-to-cloud lineage: findings + SBOM digests → inventory workloads/images (persists graph edges).
 */
@Service
public class CodeToCloudService {

    private static final Pattern DIGEST = Pattern.compile("sha256:[a-f0-9]{12,64}", Pattern.CASE_INSENSITIVE);
    private static final Pattern IMAGE_REF = Pattern.compile(
            "(?i)([a-z0-9._/-]+\\.(?:ecr|azurecr|gcr|pkg\\.dev)[^\\s,\"']+|docker\\.io/[^\\s,\"']+|ghcr\\.io/[^\\s,\"']+)");

    private final FindingRepository findingRepository;
    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final SbomRepository sbomRepository;

    public CodeToCloudService(FindingRepository findingRepository,
                              CloudAssetRepository assetRepository,
                              CloudAssetEdgeRepository edgeRepository,
                              SbomRepository sbomRepository) {
        this.findingRepository = findingRepository;
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.sbomRepository = sbomRepository;
    }

    @Transactional
    public Map<String, Object> link() {
        return link(null);
    }

    @Transactional
    public Map<String, Object> link(UUID tenantId) {
        List<CloudAssetEntity> assets = TenantAssets.list(assetRepository, tenantId);
        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        List<Map<String, Object>> links = new ArrayList<>();
        int matched = 0;
        int edges = 0;

        int sbomLinks = 0;
        for (SbomEntity sbom : sbomRepository.findAll()) {
            if (sbom.getImageDigest() == null || sbom.getImageDigest().isBlank()) continue;
            String dig = sbom.getImageDigest().toLowerCase(Locale.ROOT);
            for (CloudAssetEntity a : assets) {
                String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
                String blob = ((a.getName() == null ? "" : a.getName()) + " "
                        + (a.getExternalId() == null ? "" : a.getExternalId()) + " " + meta).toLowerCase(Locale.ROOT);
                if (!(blob.contains(dig) || meta.contains(dig.substring(0, Math.min(dig.length(), 20))))) continue;
                sbom.setLinkedAssetId(a.getId());
                sbomRepository.save(sbom);
                // Persist SBOM proxy → image/workload edges
                CloudAssetEntity imageNode = ensureImageAsset(tenantId, dig, a);
                if (imageNode != null) {
                    if (linkIfAbsent(imageNode.getId(), a.getId(), "deployed-as")) edges++;
                }
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("findingTitle", "SBOM " + sbom.getId());
                row.put("findingSeverity", "INFO");
                row.put("findingLocation", sbom.getTarget());
                row.put("cveId", null);
                row.put("assetId", a.getId().toString());
                row.put("assetName", a.getName());
                row.put("assetType", a.getAssetType());
                row.put("provider", a.getProvider());
                row.put("public", a.isPublicExposure());
                row.put("matchReason", "sbom-digest");
                row.put("lineage", "sbom → " + dig + " → " + a.getAssetType() + ":" + a.getName());
                links.add(row);
                sbomLinks++;
                break;
            }
            if (sbomLinks >= 40) break;
        }

        for (FindingEntity f : findings) {
            Match hit = match(f, assets);
            if (hit == null) continue;
            matched++;
            String reason = hit.reason;
            if ("image-digest".equals(reason) || "image-ref".equals(reason)) {
                Matcher dm = DIGEST.matcher(
                        ((f.getLocation() == null ? "" : f.getLocation()) + " "
                                + (f.getRawEvidence() == null ? "" : f.getRawEvidence())).toLowerCase(Locale.ROOT));
                if (dm.find()) {
                    CloudAssetEntity imageNode = ensureImageAsset(tenantId, dm.group().toLowerCase(Locale.ROOT), hit.asset);
                    if (imageNode != null) {
                        if (linkIfAbsent(imageNode.getId(), hit.asset.getId(), "deployed-as")) edges++;
                        if (linkIfAbsent(imageNode.getId(), hit.asset.getId(), "built-as")) edges++;
                    }
                }
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingTitle", f.getTitle());
            row.put("findingSeverity", f.getSeverity() == null ? "" : f.getSeverity().name());
            row.put("findingLocation", f.getLocation());
            row.put("cveId", f.getCveId());
            row.put("assetId", hit.asset.getId().toString());
            row.put("assetName", hit.asset.getName());
            row.put("assetType", hit.asset.getAssetType());
            row.put("provider", hit.asset.getProvider());
            row.put("public", hit.asset.isPublicExposure());
            row.put("matchReason", hit.reason);
            row.put("lineage", "finding → " + hit.reason + " → " + hit.asset.getAssetType() + ":" + hit.asset.getName());
            links.add(row);
            if (links.size() >= 80) break;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("matched", matched + sbomLinks);
        m.put("sbomLinks", sbomLinks);
        m.put("edgesAdded", edges);
        m.put("links", links);
        m.put("unmatchedFindings", Math.max(0, findings.size() - matched));
        m.put("assets", assets.size());
        m.put("tenantId", tenantId == null ? null : tenantId.toString());
        return m;
    }

    private CloudAssetEntity ensureImageAsset(UUID tenantId, String digest, CloudAssetEntity workload) {
        if (digest == null || digest.isBlank()) return null;
        String provider = workload.getProvider() == null ? "aws" : workload.getProvider();
        return TenantAssets.find(assetRepository, tenantId, provider, digest).orElseGet(() -> {
            CloudAssetEntity e = new CloudAssetEntity();
            e.setId(UUID.randomUUID());
            e.setTenantId(TenantScope.normalize(tenantId));
            e.setProvider(provider);
            e.setAssetType("container-image");
            e.setExternalId(digest);
            e.setName(digest);
            e.setRegion(workload.getRegion());
            e.setAccountId(workload.getAccountId());
            e.setMetadataJson("{\"imageDigest\":\"" + digest + "\"}");
            return assetRepository.save(e);
        });
    }

    private boolean linkIfAbsent(UUID from, UUID to, String relation) {
        if (from == null || to == null || from.equals(to)) return false;
        if (edgeRepository.existsByFromAssetIdAndToAssetIdAndRelation(from, to, relation)) return false;
        CloudAssetEdgeEntity e = new CloudAssetEdgeEntity();
        e.setId(UUID.randomUUID());
        e.setFromAssetId(from);
        e.setToAssetId(to);
        e.setRelation(relation);
        edgeRepository.save(e);
        return true;
    }

    private Match match(FindingEntity f, List<CloudAssetEntity> assets) {
        String loc = (f.getLocation() == null ? "" : f.getLocation()).toLowerCase(Locale.ROOT);
        String title = (f.getTitle() == null ? "" : f.getTitle()).toLowerCase(Locale.ROOT);
        String pkg = (f.getPackageName() == null ? "" : f.getPackageName()).toLowerCase(Locale.ROOT);
        String evidence = (f.getRawEvidence() == null ? "" : f.getRawEvidence()).toLowerCase(Locale.ROOT);
        String blob = loc + " " + title + " " + pkg + " " + evidence;

        Matcher dm = DIGEST.matcher(blob);
        List<String> digests = new ArrayList<>();
        while (dm.find()) digests.add(dm.group().toLowerCase(Locale.ROOT));
        Matcher im = IMAGE_REF.matcher(blob);
        List<String> images = new ArrayList<>();
        while (im.find()) images.add(im.group().toLowerCase(Locale.ROOT));

        CloudAssetEntity best = null;
        int bestScore = 0;
        String reason = "";
        for (CloudAssetEntity a : assets) {
            int score = 0;
            String why = "";
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
            String name = a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT);
            String ext = a.getExternalId() == null ? "" : a.getExternalId().toLowerCase(Locale.ROOT);

            for (String d : digests) {
                if (meta.contains(d) || ext.contains(d) || name.contains(d)) {
                    score += 8;
                    why = "image-digest";
                }
            }
            for (String img : images) {
                if (meta.contains(img) || ext.contains(img) || name.contains(img)
                        || (img.contains(name) && !name.isBlank())) {
                    score += 6;
                    if (why.isBlank()) why = "image-ref";
                }
            }
            String type = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
            if ((type.contains("eks") || type.contains("aks") || type.contains("gke") || type.contains("cluster")
                    || type.contains("ecs") || type.contains("workload"))
                    && !name.isBlank() && blob.contains(name)) {
                score += 5;
                if (why.isBlank()) why = "cluster-name";
            }
            if (a.getExternalId() != null && blob.contains(ext) && ext.length() >= 4) {
                score += 5;
                if (why.isBlank()) why = "external-id";
            }
            if (!name.isBlank() && blob.contains(name) && name.length() >= 3) {
                score += 3;
                if (why.isBlank()) why = "name";
            }
            if (f.getCveId() != null && meta.contains(f.getCveId().toLowerCase(Locale.ROOT))) {
                score += 2;
                if (why.isBlank()) why = "cve-meta";
            }
            if (score > bestScore) {
                bestScore = score;
                best = a;
                reason = why;
            }
        }
        return bestScore >= 3 ? new Match(best, reason.isBlank() ? "heuristic" : reason) : null;
    }

    private record Match(CloudAssetEntity asset, String reason) {}
}
