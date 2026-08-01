package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Secret blast-radius (Wiz-inspired): leaked SECRET findings + Secrets Manager/SSM/KMS assets
 * joined to can-read-secret / can-decrypt / can-access edges. Detection cue, not a vault product.
 */
@Service
public class SecretBlastRadiusService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final FindingRepository findingRepository;

    public SecretBlastRadiusService(CloudAssetRepository assetRepository,
                                    CloudAssetEdgeRepository edgeRepository,
                                    FindingRepository findingRepository) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.findingRepository = findingRepository;
    }

    public Map<String, Object> blastRadius(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        List<CloudAssetEntity> assets = tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        Set<UUID> ids = new LinkedHashSet<>();
        for (CloudAssetEntity a : assets) {
            byId.put(a.getId(), a);
            ids.add(a.getId());
        }

        List<CloudAssetEntity> secrets = assets.stream().filter(SecretBlastRadiusService::isSecretAsset).toList();
        Map<UUID, List<CloudAssetEdgeEntity>> readers = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!ids.contains(e.getFromAssetId()) || !ids.contains(e.getToAssetId())) continue;
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (!(rel.contains("can-read-secret") || rel.contains("can-decrypt")
                    || rel.contains("can-access") || rel.contains("admin-of"))) continue;
            readers.computeIfAbsent(e.getToAssetId(), k -> new ArrayList<>()).add(e);
            readers.computeIfAbsent(e.getFromAssetId(), k -> new ArrayList<>()).add(e);
        }

        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        List<FindingEntity> secretFindings = findings.stream()
                .filter(f -> f.getCategory() == FindingCategory.SECRET)
                .filter(f -> f.getStatus() == null || f.getStatus() == FindingStatus.OPEN)
                .toList();

        List<Map<String, Object>> rows = new ArrayList<>();
        int secretsWithReaders = 0;
        int publicSecrets = 0;

        for (CloudAssetEntity secret : secrets) {
            List<CloudAssetEdgeEntity> edges = readers.getOrDefault(secret.getId(), List.of());
            Set<String> principals = new LinkedHashSet<>();
            for (CloudAssetEdgeEntity e : edges) {
                UUID other = e.getFromAssetId().equals(secret.getId()) ? e.getToAssetId() : e.getFromAssetId();
                CloudAssetEntity p = byId.get(other);
                if (p != null) principals.add(p.getName() == null ? p.getExternalId() : p.getName());
            }
            if (!principals.isEmpty()) secretsWithReaders++;
            if (secret.isPublicExposure()) publicSecrets++;
            int risk = (secret.isPublicExposure() ? 40 : 0) + Math.min(40, principals.size() * 8)
                    + Math.min(20, secret.getCriticality() * 4);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("kind", "SECRET_ASSET");
            row.put("assetId", secret.getId().toString());
            row.put("name", secret.getName());
            row.put("type", secret.getAssetType());
            row.put("provider", secret.getProvider());
            row.put("public", secret.isPublicExposure());
            row.put("readerCount", principals.size());
            row.put("readers", principals.stream().limit(12).toList());
            row.put("riskScore", Math.min(100, risk));
            row.put("severity", risk >= 70 ? "CRITICAL" : risk >= 45 ? "HIGH" : "MEDIUM");
            rows.add(row);
        }

        for (FindingEntity f : secretFindings) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("kind", "SECRET_FINDING");
            row.put("findingId", f.getId().toString());
            row.put("title", f.getTitle());
            row.put("location", f.getLocation());
            row.put("severity", f.getSeverity() == null ? "UNKNOWN" : f.getSeverity().name());
            row.put("riskScore", Math.max(f.getRiskScore(), 50));
            row.put("exposure", f.getExposure() == null ? "UNKNOWN" : f.getExposure().name());
            row.put("remediation", f.getRemediation());
            rows.add(row);
        }

        rows.sort((a, b) -> Integer.compare(
                ((Number) b.get("riskScore")).intValue(),
                ((Number) a.get("riskScore")).intValue()));
        if (rows.size() > cap) rows = new ArrayList<>(rows.subList(0, cap));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("secretAssets", secrets.size());
        out.put("secretsWithReaders", secretsWithReaders);
        out.put("publicSecrets", publicSecrets);
        out.put("openSecretFindings", secretFindings.size());
        out.put("items", rows);
        out.put("count", rows.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "Secret blast radius from secret assets + can-read-secret edges + SECRET findings");
        return out;
    }

    private static boolean isSecretAsset(CloudAssetEntity a) {
        String t = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
        String name = a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT);
        return t.contains("secret") || t.contains("ssm") || t.contains("kms") || t.contains("keyvault")
                || t.contains("vault") || name.contains("secret") || name.contains("/secrets/");
    }
}
