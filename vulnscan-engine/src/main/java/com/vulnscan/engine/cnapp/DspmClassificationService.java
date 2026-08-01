package com.vulnscan.engine.cnapp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.external.ProcessRunner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * DSPM classification import: AWS Macie + Azure Purview + GCP SCC/DLP → asset tags + findings.
 */
@Service
public class DspmClassificationService {

    private static final Logger log = LoggerFactory.getLogger(DspmClassificationService.class);
    private static final Pattern SENSITIVE_NAME = Pattern.compile(
            "(?i)(pii|phi|ssn|pci|cardholder|passport|patient|salary|payroll|secret|credential|backup|dump|gdpr)");

    private final CloudAssetRepository assetRepository;
    private final ProcessRunner processRunner;
    private final ObjectMapper mapper = new ObjectMapper();

    public DspmClassificationService(CloudAssetRepository assetRepository, ProcessRunner processRunner) {
        this.assetRepository = assetRepository;
        this.processRunner = processRunner;
    }

    @Transactional
    public List<FindingDraft> importClassifications(String target, String profile) {
        String lower = target == null ? "aws" : target.toLowerCase(Locale.ROOT).trim();
        List<FindingDraft> out = new ArrayList<>();
        if (lower.startsWith("azure")) {
            out.addAll(importPurview());
            out.addAll(heuristicClassify("azure"));
        } else if (lower.startsWith("gcp")) {
            out.addAll(importGcpSccDlp(projectFrom(lower)));
            out.addAll(heuristicClassify("gcp"));
        } else {
            out.addAll(importMacie(profile, regionFrom(lower)));
            out.addAll(heuristicClassify("aws"));
        }
        if (out.isEmpty()) {
            out.add(info("No Macie/Purview/SCC classifications imported — CLIs missing or no active findings"));
        }
        return out;
    }

    private List<FindingDraft> importMacie(String profile, String region) {
        List<FindingDraft> out = new ArrayList<>();
        if (!processRunner.commandExists("aws")) {
            out.add(info("AWS CLI missing — Macie classification import skipped"));
            return out;
        }
        List<String> cmd = new ArrayList<>(List.of("aws", "macie2", "list-findings",
                "--region", region, "--max-results", "25", "--output", "json"));
        if (profile != null && !profile.isBlank()) {
            cmd.add("--profile");
            cmd.add(profile);
        }
        ProcessRunner.ProcessOutcome list = processRunner.run(cmd, 60);
        if (!list.success()) {
            log.debug("macie list-findings: {}", list.stderr());
            return out;
        }
        try {
            JsonNode root = mapper.readTree(list.stdout());
            JsonNode ids = root.path("findingIds");
            if (!ids.isArray() || ids.isEmpty()) return out;
            List<String> idArgs = new ArrayList<>();
            int n = 0;
            for (JsonNode id : ids) {
                if (n++ >= 15) break;
                idArgs.add(id.asText());
            }
            List<String> getCmd = new ArrayList<>(List.of("aws", "macie2", "get-findings",
                    "--region", region, "--finding-ids"));
            getCmd.addAll(idArgs);
            getCmd.add("--output");
            getCmd.add("json");
            if (profile != null && !profile.isBlank()) {
                getCmd.add("--profile");
                getCmd.add(profile);
            }
            ProcessRunner.ProcessOutcome get = processRunner.run(getCmd, 90);
            if (!get.success()) return out;
            JsonNode findings = mapper.readTree(get.stdout()).path("findings");
            for (JsonNode f : findings) {
                String bucket = f.path("resourcesAffected").path("s3Bucket").path("name").asText("");
                String severity = f.path("severity").path("description").asText("HIGH");
                Set<String> labels = new LinkedHashSet<>();
                for (JsonNode d : f.path("classificationDetails").path("result").path("sensitiveData")) {
                    String cat = d.path("category").asText("");
                    if (!cat.isBlank()) labels.add(normalizeLabel(cat));
                    for (JsonNode det : d.path("detections")) {
                        String t = det.path("type").asText("");
                        if (!t.isBlank()) labels.add(normalizeLabel(t));
                    }
                }
                if (labels.isEmpty()) labels.add("SENSITIVE");
                stampAsset("aws", bucket, labels, "macie");
                Severity sev = severity.toUpperCase(Locale.ROOT).contains("HIGH")
                        || severity.toUpperCase(Locale.ROOT).contains("CRITICAL")
                        ? Severity.CRITICAL : Severity.HIGH;
                out.add(classifiedFinding("Macie classified data: " + String.join(",", labels) + " in s3://" + bucket,
                        f.path("title").asText("Macie sensitive data finding"), sev,
                        "s3://" + bucket, "DSPM|MACIE|" + String.join("|", labels),
                        "aws-macie", "dspm|macie|" + f.path("id").asText(bucket + labels)));
            }
        } catch (Exception e) {
            log.debug("macie parse: {}", e.getMessage());
        }
        return out;
    }

    private List<FindingDraft> importPurview() {
        List<FindingDraft> out = new ArrayList<>();
        if (!processRunner.commandExists("az")) {
            out.add(info("Azure CLI missing — Purview classification import skipped"));
            return out;
        }
        ProcessRunner.ProcessOutcome r = processRunner.run(
                List.of("az", "purview", "account", "list", "-o", "json"), 60);
        if (!r.success() || r.stdout() == null || r.stdout().isBlank()) {
            return out;
        }
        try {
            JsonNode arr = mapper.readTree(r.stdout());
            if (!arr.isArray()) return out;
            for (JsonNode a : arr) {
                String name = a.path("name").asText("purview");
                String endpoint = a.path("properties").path("endpoint").asText(
                        a.path("endpoint").asText(""));
                out.add(new FindingDraft()
                        .setTitle("Purview account present: " + name)
                        .setDescription("Microsoft Purview account detected"
                                + (endpoint.isBlank() ? "" : " @ " + endpoint)
                                + ". Stamping sensitive-named Azure storage from inventory.")
                        .setSeverity(Severity.INFO)
                        .setCategory(FindingCategory.INFO)
                        .setSubCategory("DSPM_PURVIEW")
                        .setLocation(a.path("id").asText(name))
                        .setComplianceTags("DSPM|PURVIEW")
                        .setRemediation("Connect Purview scans; export classified assets or rely on inventory name heuristics.")
                        .setEngineUsed("az-purview")
                        .setRawTool("az")
                        .setFingerprint("dspm|purview|" + name));
            }
            // Stamp Azure storage/SQL with sensitive names as Purview-class proxies
            for (CloudAssetEntity asset : assetRepository.findAll()) {
                if (!"azure".equalsIgnoreCase(asset.getProvider())) continue;
                String type = asset.getAssetType() == null ? "" : asset.getAssetType().toLowerCase(Locale.ROOT);
                if (!(type.contains("storage") || type.contains("sql") || type.contains("keyvault"))) continue;
                String n = asset.getName() == null ? "" : asset.getName();
                if (!SENSITIVE_NAME.matcher(n).find()) continue;
                Set<String> labels = inferLabels(n);
                stampAssetEntity(asset, labels, "purview-heuristic");
                out.add(classifiedFinding("Purview-heuristic classified: " + String.join(",", labels) + " on " + n,
                        "Azure data asset name matches regulated-data patterns; Purview account present in subscription.",
                        asset.isPublicExposure() ? Severity.CRITICAL : Severity.HIGH,
                        asset.getExternalId(), "DSPM|PURVIEW|" + String.join("|", labels),
                        "az-purview", "dspm|purview-h|" + asset.getExternalId()));
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    private List<FindingDraft> importGcpSccDlp(String project) {
        List<FindingDraft> out = new ArrayList<>();
        if (!processRunner.commandExists("gcloud")) {
            out.add(info("gcloud missing — GCP SCC/DLP classification import skipped"));
            return out;
        }
        String proj = project;
        if (proj == null || proj.isBlank()) {
            ProcessRunner.ProcessOutcome p = processRunner.run(
                    List.of("gcloud", "config", "get-value", "project"), 20);
            proj = p.success() ? p.stdout().trim() : "";
        }
        // Security Command Center findings (sensitive data / misconfig)
        List<String> cmd = new ArrayList<>(List.of("gcloud", "scc", "findings", "list",
                "organizations/-", "--format=json", "--limit=25"));
        if (proj != null && !proj.isBlank()) {
            // prefer project-sourced findings when org list fails
        }
        ProcessRunner.ProcessOutcome scc = processRunner.run(cmd, 90);
        if (!scc.success()) {
            // fallback: project-level asset search via asset inventory names
            log.debug("scc findings list: {}", scc.stderr());
        } else {
            try {
                JsonNode arr = mapper.readTree(scc.stdout());
                if (arr.isArray()) {
                    int n = 0;
                    for (JsonNode f : arr) {
                        if (n++ >= 20) break;
                        String cat = f.path("category").asText(f.path("finding").path("category").asText(""));
                        String resource = f.path("resourceName").asText(
                                f.path("finding").path("resourceName").asText(""));
                        String cl = (cat + " " + resource).toLowerCase(Locale.ROOT);
                        if (!(cl.contains("sensitive") || cl.contains("data") || cl.contains("pii")
                                || cl.contains("secret") || cl.contains("exposure") || cl.contains("storage"))) {
                            continue;
                        }
                        Set<String> labels = inferLabels(cat + " " + resource);
                        if (labels.isEmpty()) labels.add("SENSITIVE");
                        String bucket = extractGcsName(resource);
                        if (!bucket.isBlank()) stampAsset("gcp", "gs://" + bucket, labels, "scc");
                        out.add(classifiedFinding("SCC classified signal: " + cat,
                                resource, Severity.HIGH, resource,
                                "DSPM|SCC|" + String.join("|", labels),
                                "gcloud-scc", "dspm|scc|" + f.path("name").asText(resource + cat)));
                    }
                }
            } catch (Exception e) {
                log.debug("scc parse: {}", e.getMessage());
            }
        }
        // DLP inspect templates presence (control-plane signal)
        if (proj != null && !proj.isBlank()) {
            ProcessRunner.ProcessOutcome dlp = processRunner.run(
                    List.of("gcloud", "dlp", "inspect-templates", "list", "--project=" + proj, "--format=json"), 60);
            if (dlp.success() && dlp.stdout() != null && dlp.stdout().trim().startsWith("[")) {
                try {
                    JsonNode arr = mapper.readTree(dlp.stdout());
                    if (arr.isArray() && !arr.isEmpty()) {
                        out.add(new FindingDraft()
                                .setTitle("GCP DLP inspect templates present (" + arr.size() + ")")
                                .setDescription("DLP templates detected — sensitive-named GCS buckets stamped from inventory.")
                                .setSeverity(Severity.INFO)
                                .setCategory(FindingCategory.INFO)
                                .setSubCategory("DSPM_DLP")
                                .setLocation("gcp:" + proj)
                                .setComplianceTags("DSPM|DLP")
                                .setEngineUsed("gcloud-dlp")
                                .setRawTool("gcloud")
                                .setFingerprint("dspm|dlp|" + proj));
                        for (CloudAssetEntity asset : assetRepository.findAll()) {
                            if (!"gcp".equalsIgnoreCase(asset.getProvider())) continue;
                            if (!"gcs".equalsIgnoreCase(asset.getAssetType())) continue;
                            String n = asset.getName() == null ? "" : asset.getName();
                            if (!SENSITIVE_NAME.matcher(n).find()) continue;
                            Set<String> labels = inferLabels(n);
                            stampAssetEntity(asset, labels, "dlp-heuristic");
                            out.add(classifiedFinding("DLP-heuristic classified GCS: " + n,
                                    "Bucket name matches regulated-data patterns; DLP templates configured.",
                                    asset.isPublicExposure() ? Severity.CRITICAL : Severity.HIGH,
                                    asset.getExternalId(), "DSPM|DLP|" + String.join("|", labels),
                                    "gcloud-dlp", "dspm|dlp-h|" + asset.getExternalId()));
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        }
        return out;
    }

    private List<FindingDraft> heuristicClassify(String provider) {
        List<FindingDraft> out = new ArrayList<>();
        for (CloudAssetEntity a : assetRepository.findAll()) {
            if (!provider.equalsIgnoreCase(a.getProvider())) continue;
            String type = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
            if (!(type.contains("s3") || type.contains("storage") || type.contains("gcs")
                    || type.contains("sql") || type.contains("rds") || type.contains("keyvault"))) {
                continue;
            }
            if (a.getTagsJson() != null && a.getTagsJson().toLowerCase(Locale.ROOT).contains("classification")) {
                continue;
            }
            String n = a.getName() == null ? "" : a.getName();
            if (!SENSITIVE_NAME.matcher(n).find()) continue;
            Set<String> labels = inferLabels(n);
            stampAssetEntity(a, labels, "name-heuristic");
            out.add(classifiedFinding("Name-heuristic classified: " + String.join(",", labels) + " on " + n,
                    "Asset name suggests regulated/secret data; stamped for attack-path DSPM scoring.",
                    a.isPublicExposure() ? Severity.CRITICAL : Severity.MEDIUM,
                    a.getExternalId(), "DSPM|HEURISTIC|" + String.join("|", labels),
                    "dspm-classify@0.2", "dspm|name|" + a.getExternalId()));
            if (out.size() >= 30) break;
        }
        return out;
    }

    private void stampAsset(String provider, String bucketName, Set<String> labels, String source) {
        if (bucketName == null || bucketName.isBlank()) return;
        String ext = bucketName;
        CloudAssetEntity a = assetRepository.findByProviderAndExternalId(provider, ext).orElse(null);
        if (a == null && !ext.startsWith("s3://") && !ext.startsWith("gs://")) {
            a = assetRepository.findByProviderAndExternalId(provider, "s3://" + bucketName).orElse(null);
            if (a == null) {
                a = assetRepository.findByProviderAndExternalId(provider, "gs://" + bucketName).orElse(null);
            }
        }
        if (a == null) {
            for (CloudAssetEntity c : assetRepository.findAll()) {
                if (provider.equalsIgnoreCase(c.getProvider())
                        && c.getName() != null && c.getName().equalsIgnoreCase(
                        bucketName.replace("s3://", "").replace("gs://", ""))) {
                    a = c;
                    break;
                }
            }
        }
        if (a == null) return;
        stampAssetEntity(a, labels, source);
    }

    private void stampAssetEntity(CloudAssetEntity a, Set<String> labels, String source) {
        Map<String, Object> tags = new LinkedHashMap<>();
        tags.put("classification", labels);
        tags.put("source", source);
        try {
            a.setTagsJson(mapper.writeValueAsString(tags));
        } catch (Exception e) {
            a.setTagsJson("{\"classification\":" + labels + "}");
        }
        String meta = a.getMetadataJson() == null ? "{}" : a.getMetadataJson();
        if (!meta.contains("classification")) {
            a.setMetadataJson(meta.substring(0, Math.min(meta.length(), 7500))
                    + ",\"classification\":" + labels);
        }
        assetRepository.save(a);
    }

    private static Set<String> inferLabels(String blob) {
        Set<String> labels = new LinkedHashSet<>();
        String u = blob == null ? "" : blob.toUpperCase(Locale.ROOT);
        if (u.contains("PII") || u.contains("GDPR") || u.contains("SSN") || u.contains("PASSPORT")) labels.add("PII");
        if (u.contains("PCI") || u.contains("CARD") || u.contains("PAN")) labels.add("PCI");
        if (u.contains("PHI") || u.contains("HEALTH") || u.contains("PATIENT") || u.contains("HIPAA")) labels.add("PHI");
        if (u.contains("SECRET") || u.contains("CREDENTIAL") || u.contains("PASSWORD") || u.contains("KEY")) {
            labels.add("SECRET");
        }
        if (labels.isEmpty() && SENSITIVE_NAME.matcher(blob == null ? "" : blob).find()) labels.add("SENSITIVE");
        return labels;
    }

    private static String extractGcsName(String resource) {
        if (resource == null) return "";
        int idx = resource.indexOf("/buckets/");
        if (idx >= 0) {
            String rest = resource.substring(idx + "/buckets/".length());
            int slash = rest.indexOf('/');
            return slash > 0 ? rest.substring(0, slash) : rest;
        }
        if (resource.startsWith("gs://")) {
            String rest = resource.substring(5);
            int slash = rest.indexOf('/');
            return slash > 0 ? rest.substring(0, slash) : rest;
        }
        return "";
    }

    private static String normalizeLabel(String raw) {
        String u = raw.toUpperCase(Locale.ROOT).replace(' ', '_');
        if (u.contains("PII") || u.contains("NAME") || u.contains("ADDRESS")) return "PII";
        if (u.contains("PCI") || u.contains("CREDIT") || u.contains("CARD")) return "PCI";
        if (u.contains("PHI") || u.contains("HEALTH") || u.contains("MEDICAL")) return "PHI";
        if (u.contains("SECRET") || u.contains("KEY") || u.contains("PASSWORD") || u.contains("CREDENTIAL")) {
            return "SECRET";
        }
        return u.length() > 32 ? u.substring(0, 32) : u;
    }

    private static String regionFrom(String target) {
        if (target.contains(":")) return target.substring(target.indexOf(':') + 1);
        return "us-east-1";
    }

    private static String projectFrom(String target) {
        if (target.contains(":")) return target.substring(target.indexOf(':') + 1);
        return "";
    }

    private FindingDraft classifiedFinding(String title, String desc, Severity sev, String loc,
                                           String tags, String engine, String fp) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(sev)
                .setCategory(FindingCategory.MISCONFIG)
                .setSubCategory("DSPM_CLASSIFIED")
                .setExposure(Exposure.INTERNAL)
                .setLocation(loc)
                .setComplianceTags(tags)
                .setRemediation("Restrict access; encrypt; monitor exfil; verify classification in Macie/Purview/DLP.")
                .setEngineUsed(engine)
                .setRawTool(engine)
                .setFingerprint(fp);
    }

    private FindingDraft info(String title) {
        return new FindingDraft()
                .setTitle(title)
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setSubCategory("DSPM_CLASSIFIED")
                .setComplianceTags("DSPM")
                .setEngineUsed("dspm-classify@0.2")
                .setRawTool("dspm-classify")
                .setFingerprint("dspm|classify|info|" + title);
    }
}
