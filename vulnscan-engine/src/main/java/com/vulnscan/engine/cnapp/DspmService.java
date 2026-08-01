package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * DSPM: inventory heuristics + Macie/Purview classification import when available.
 */
@Service
public class DspmService {

    private static final Set<String> DATA_TYPES = Set.of(
            "s3", "storage", "gcs", "rds", "sql-server", "cloudsql", "keyvault", "dynamodb", "bigquery");
    private static final Pattern SENSITIVE = Pattern.compile(
            "(?i)(pii|phi|ssn|pci|cardholder|passport|patient|salary|payroll|secret|credential|backup|dump)");

    private final CloudAssetRepository assetRepository;
    private final DspmClassificationService classificationService;

    public DspmService(CloudAssetRepository assetRepository,
                       DspmClassificationService classificationService) {
        this.assetRepository = assetRepository;
        this.classificationService = classificationService;
    }

    public Map<String, Object> summary(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        List<CloudAssetEntity> assets = tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
        int dataStores = 0;
        int classified = 0;
        int publicData = 0;
        int unencrypted = 0;
        int sensitiveNamed = 0;
        List<Map<String, Object>> top = new ArrayList<>();
        for (CloudAssetEntity a : assets) {
            String type = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
            if (!isDataStore(type)) continue;
            dataStores++;
            String tags = a.getTagsJson() == null ? "" : a.getTagsJson().toLowerCase(Locale.ROOT);
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
            String name = a.getName() == null ? "" : a.getName();
            boolean isClassified = tags.contains("classification") || tags.contains("\"pii\"")
                    || tags.contains("\"pci\"") || tags.contains("\"phi\"");
            boolean isPublic = a.isPublicExposure();
            boolean isUnenc = meta.contains("\"ssealgorithm\":\"none\"") || meta.contains("\"encryption\":\"disabled\"")
                    || meta.contains("\"enableencryption\":false") || meta.contains("\"encrypted\":false")
                    || meta.contains("\"storageencrypted\":false");
            boolean isSensitive = SENSITIVE.matcher(name).find() || SENSITIVE.matcher(meta).find();
            if (isClassified) classified++;
            if (isPublic) publicData++;
            if (isUnenc) unencrypted++;
            if (isSensitive) sensitiveNamed++;
            if (!(isClassified || isPublic || isUnenc || isSensitive)) continue;
            int risk = (isPublic ? 40 : 0) + (isClassified ? 25 : 0) + (isUnenc ? 20 : 0) + (isSensitive ? 15 : 0);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("assetId", a.getId().toString());
            row.put("name", a.getName());
            row.put("type", a.getAssetType());
            row.put("provider", a.getProvider());
            row.put("public", isPublic);
            row.put("classified", isClassified);
            row.put("unencrypted", isUnenc);
            row.put("sensitiveNamed", isSensitive);
            row.put("riskScore", Math.min(100, risk));
            row.put("severity", risk >= 60 ? "CRITICAL" : risk >= 40 ? "HIGH" : "MEDIUM");
            List<String> owners = AttackPathRankerService.ownersFromTags(a.getTagsJson());
            row.put("owners", owners);
            row.put("assignee", owners.isEmpty() ? null : owners.get(0));
            top.add(row);
        }
        top.sort((a, b) -> Integer.compare(
                ((Number) b.get("riskScore")).intValue(),
                ((Number) a.get("riskScore")).intValue()));
        if (top.size() > cap) top = new ArrayList<>(top.subList(0, cap));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dataStores", dataStores);
        out.put("classified", classified);
        out.put("publicData", publicData);
        out.put("unencrypted", unencrypted);
        out.put("sensitiveNamed", sensitiveNamed);
        out.put("topAssets", top);
        out.put("count", top.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "DSPM posture from inventory classifications + public/unencrypted signals");
        return out;
    }

    public List<FindingDraft> assess(String target) {
        String provider = providerOf(target);
        List<FindingDraft> out = new ArrayList<>(classificationService.importClassifications(target, null));
        for (CloudAssetEntity a : assetRepository.findAll()) {
            if (provider != null && !provider.equalsIgnoreCase(a.getProvider())) continue;
            String type = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
            if (!isDataStore(type)) continue;
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson();
            String tags = a.getTagsJson() == null ? "" : a.getTagsJson();
            String name = a.getName() == null ? a.getExternalId() : a.getName();

            if (tags.toLowerCase(Locale.ROOT).contains("classification")
                    || tags.toLowerCase(Locale.ROOT).contains("\"pii\"")
                    || tags.toLowerCase(Locale.ROOT).contains("\"pci\"")) {
                Severity sev = a.isPublicExposure() ? Severity.CRITICAL : Severity.HIGH;
                out.add(finding("Classified data asset: " + name, sev, a,
                        "Asset carries DSPM classification labels: " + tags,
                        "Enforce least-privilege IAM, encryption, and monitoring for classified stores.",
                        "DSPM_CLASSIFIED", a.isPublicExposure() ? Exposure.PUBLIC : Exposure.INTERNAL));
            }

            if (a.isPublicExposure()) {
                out.add(finding("Public data store: " + name, Severity.CRITICAL, a,
                        "Data asset is publicly exposed.",
                        "Block public ACLs; use private endpoints + IAM.",
                        "DSPM_PUBLIC_DATA", Exposure.PUBLIC));
            }
            if (SENSITIVE.matcher(name).find() || SENSITIVE.matcher(meta).find()) {
                Severity sev = a.isPublicExposure() ? Severity.CRITICAL : Severity.HIGH;
                out.add(finding("Sensitive-named data asset: " + name, sev, a,
                        "Name/metadata suggests regulated or secret data (PII/PCI/PHI heuristics).",
                        "Classify data, encrypt, restrict access, monitor exfil paths.",
                        "DSPM_SENSITIVE", a.isPublicExposure() ? Exposure.PUBLIC : Exposure.INTERNAL));
            }
            String m = meta.toLowerCase(Locale.ROOT);
            if (m.contains("\"ssealgorithm\":\"none\"") || m.contains("\"encryption\":\"disabled\"")
                    || m.contains("\"enableencryption\":false") || m.contains("\"encrypted\":false")) {
                out.add(finding("Unencrypted data store: " + name, Severity.HIGH, a,
                        "Encryption appears disabled in asset metadata.",
                        "Enable CMEK/SSE encryption at rest.",
                        "DSPM_UNENCRYPTED", Exposure.INTERNAL));
            }
            if (type.contains("s3") || type.contains("storage") || type.contains("gcs")) {
                if (m.contains("\"publicaccessblockconfiguration\"") && m.contains("\"blockpublicacls\":false")
                        || m.contains("allowblobpublicaccess\":true")
                        || m.contains("\"allusers\"") || m.contains("allauthenticatedusers")) {
                    out.add(finding("Weak public-access controls on " + name, Severity.CRITICAL, a,
                            "Bucket/storage public access block incomplete or AllUsers grant present.",
                            "Enable public access block; remove AllUsers/AllAuthenticatedUsers.",
                            "DSPM_PUBLIC_ACL", Exposure.PUBLIC));
                }
                if (m.contains("\"versioning\"") && (m.contains("\"status\":\"suspended\"")
                        || m.contains("\"status\":null") || !m.contains("\"status\":\"enabled\""))) {
                    if (SENSITIVE.matcher(name).find()) {
                        out.add(finding("Sensitive bucket without versioning: " + name, Severity.MEDIUM, a,
                                "Sensitive-named store lacks object versioning (recovery/ransomware resilience).",
                                "Enable versioning and MFA delete where supported.",
                                "DSPM_NO_VERSIONING", Exposure.INTERNAL));
                    }
                }
                if (!m.contains("loggingenabled") && !m.contains("\"logging\"")
                        && !m.contains("diagnosticsettings")) {
                    out.add(finding("Data store without access logging: " + name, Severity.MEDIUM, a,
                            "No bucket/storage access logging markers in inventory metadata.",
                            "Enable server access logging / diagnostic settings to a locked log bucket.",
                            "DSPM_NO_LOGGING", Exposure.INTERNAL));
                }
            }
            if (type.contains("rds") || type.contains("sql") || type.contains("cloudsql")) {
                if (m.contains("\"storageencrypted\":false") || m.contains("\"diskencryptionconfiguration\"")
                        && m.contains("\"enabled\":false")) {
                    out.add(finding("Database storage not encrypted: " + name, Severity.HIGH, a,
                            "RDS/SQL encryption-at-rest appears disabled.",
                            "Enable storage encryption / CMEK and rotate keys.",
                            "DSPM_DB_UNENCRYPTED", Exposure.INTERNAL));
                }
                if (m.contains("\"backupretentionperiod\":0") || m.contains("\"backupconfiguration\"")
                        && m.contains("\"enabled\":false")) {
                    out.add(finding("Database backups disabled: " + name, Severity.MEDIUM, a,
                            "Backup retention appears zero/disabled.",
                            "Enable automated backups with retention ≥ 7 days.",
                            "DSPM_NO_BACKUP", Exposure.INTERNAL));
                }
            }
        }
        if (out.isEmpty()) {
            out.add(new FindingDraft()
                    .setTitle("DSPM assessment completed — no high-signal data exposures in inventory")
                    .setDescription("Run CLOUD_INVENTORY first so data stores are present.")
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setSubCategory("DSPM")
                    .setComplianceTags("DSPM")
                    .setEngineUsed("builtin-dspm@0.1")
                    .setRawTool("builtin-dspm")
                    .setFingerprint("dspm|empty|" + provider));
        }
        return out;
    }

    private boolean isDataStore(String type) {
        if (DATA_TYPES.contains(type)) return true;
        return type.contains("bucket") || type.contains("sql") || type.contains("storage")
                || type.contains("database") || type.contains("vault");
    }

    private FindingDraft finding(String title, Severity sev, CloudAssetEntity a, String desc,
                                 String rem, String sub, Exposure exp) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(sev)
                .setCategory(FindingCategory.MISCONFIG)
                .setSubCategory(sub)
                .setExposure(exp)
                .setLocation(a.getProvider() + ":" + a.getAssetType() + ":" + a.getExternalId())
                .setComplianceTags("DSPM|DATA|" + sub)
                .setRemediation(rem)
                .setEngineUsed("builtin-dspm@0.1")
                .setRawTool("builtin-dspm")
                .setFingerprint("dspm|" + sub + "|" + a.getExternalId());
    }

    private static String providerOf(String target) {
        if (target == null || target.isBlank()) return null;
        String t = target.toLowerCase(Locale.ROOT);
        if (t.startsWith("azure")) return "azure";
        if (t.startsWith("gcp")) return "gcp";
        if (t.startsWith("aws")) return "aws";
        return null;
    }
}
