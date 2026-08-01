package com.vulnscan.engine.cnapp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.HostVulnEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.correlate.ThreatIntelService;
import com.vulnscan.engine.external.ProcessRunner;
import com.vulnscan.engine.tenant.TenantAssets;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Phase A agentless engine: AWS Inspector2 / Azure Defender / GCP SCC via CLI,
 * bound tightly to inventory assets + HostVuln + KEV/EPSS for graph attack paths.
 */
@Service
public class AgentlessCloudService {

    private final ProcessRunner processRunner;
    private final AgentlessAssetBinder binder;
    private final CloudAssetRepository assetRepository;
    private final HostVulnRepository hostVulnRepository;
    private final ThreatIntelService threatIntel;
    private final ObjectMapper mapper = new ObjectMapper();

    public AgentlessCloudService(ProcessRunner processRunner,
                                 AgentlessAssetBinder binder,
                                 CloudAssetRepository assetRepository,
                                 HostVulnRepository hostVulnRepository,
                                 ThreatIntelService threatIntel) {
        this.processRunner = processRunner;
        this.binder = binder;
        this.assetRepository = assetRepository;
        this.hostVulnRepository = hostVulnRepository;
        this.threatIntel = threatIntel;
    }

    @Transactional
    public List<FindingDraft> scan(String target, String profile) {
        String lower = target == null ? "aws" : target.toLowerCase(Locale.ROOT).trim();
        if (lower.startsWith("azure")) return finalize(scanAzure(), "azure");
        if (lower.startsWith("gcp")) return finalize(scanGcp(regionOrProject(lower)), "gcp");
        return finalize(scanAws(regionOrProject(lower), profile), "aws");
    }

    public Map<String, Object> summary() {
        return summary(null);
    }

    public Map<String, Object> summary(UUID tenantId) {
        Map<String, Object> m = new LinkedHashMap<>();
        int tagged = 0;
        int publicTagged = 0;
        int stubs = 0;
        for (CloudAssetEntity a : TenantAssets.list(assetRepository, tenantId)) {
            String tags = a.getTagsJson() == null ? "" : a.getTagsJson();
            if (!tags.contains("\"agentless\"")) continue;
            tagged++;
            if (a.isPublicExposure()) publicTagged++;
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson();
            if (meta.contains("agentlessStub")) stubs++;
        }
        m.put("assetsWithAgentless", tagged);
        m.put("publicAssetsWithAgentless", publicTagged);
        m.put("agentlessStubAssets", stubs);
        m.put("hostVulnRows", hostVulnRepository.count());
        m.put("mode", "provider-cli");
        m.put("engines", List.of("inspector2", "defender-for-cloud", "scc"));
        m.put("tenantId", tenantId == null ? null : tenantId.toString());
        return m;
    }

    private List<FindingDraft> finalize(List<FindingDraft> out, String provider) {
        int bound = 0;
        int unbound = 0;
        int cves = 0;
        int kev = 0;
        for (FindingDraft f : out) {
            if (f.getSubCategory() == null || !f.getSubCategory().startsWith("AGENTLESS_")) continue;
            if (f.getSeverity() == Severity.INFO) continue;
            String tags = f.getComplianceTags() == null ? "" : f.getComplianceTags();
            if (tags.contains("BOUND")) bound++;
            else if (tags.contains("UNBOUND")) unbound++;
            if (f.getCveId() != null) cves++;
            if (f.isKev()) kev++;
        }
        out.add(new FindingDraft()
                .setTitle("Agentless sync summary (" + provider + ")")
                .setDescription("bound≈" + bound + " unbound≈" + unbound + " cves=" + cves + " kev=" + kev
                        + ". Findings joined to inventory for attack-path scoring.")
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setSubCategory("AGENTLESS_SUMMARY")
                .setComplianceTags("CNAPP|AGENTLESS|PHASE_A")
                .setEngineUsed("builtin-agentless@0.3")
                .setRawTool("builtin-agentless")
                .setFingerprint("agentless|summary|" + provider + "|" + bound + "|" + cves));
        return out;
    }

    private List<FindingDraft> scanAws(String region, String profile) {
        List<FindingDraft> out = new ArrayList<>();
        if (!processRunner.commandExists("aws")) {
            out.add(info("AWS CLI missing — agentless Inspector sync skipped", "Install awscli"));
            return out;
        }
        List<String> cmd = new ArrayList<>(List.of(
                "aws", "inspector2", "list-findings",
                "--region", region,
                "--max-results", "50",
                "--filter-criteria",
                "{\"severity\":[{\"comparison\":\"EQUALS\",\"value\":\"CRITICAL\"},"
                        + "{\"comparison\":\"EQUALS\",\"value\":\"HIGH\"}]}",
                "--output", "json"));
        if (profile != null && !profile.isBlank()) {
            cmd.add("--profile");
            cmd.add(profile);
        }
        ProcessRunner.ProcessOutcome r = processRunner.run(cmd, 120);
        if (!r.success() || r.stdout() == null || r.stdout().isBlank()) {
            List<String> simple = new ArrayList<>(List.of(
                    "aws", "inspector2", "list-findings", "--region", region,
                    "--max-results", "40", "--output", "json"));
            if (profile != null && !profile.isBlank()) {
                simple.add("--profile");
                simple.add(profile);
            }
            r = processRunner.run(simple, 120);
        }
        if (r.stdout() != null && !r.stdout().isBlank()) {
            try {
                JsonNode root = mapper.readTree(r.stdout());
                int n = 0;
                for (JsonNode f : root.path("findings")) {
                    if (n++ >= 60) break;
                    out.add(ingestInspectorFinding(f));
                }
            } catch (Exception e) {
                out.add(info("Inspector parse incomplete", e.getMessage()));
            }
        }
        if (out.stream().noneMatch(f -> f.getSubCategory() != null
                && f.getSubCategory().contains("INSPECTOR"))) {
            out.add(info("Agentless AWS scan completed — no Inspector findings (or Inspector not enabled)",
                    "Enable Amazon Inspector2 (EC2/ECR/Lambda) and grant list-findings."));
        }
        return out;
    }

    private FindingDraft ingestInspectorFinding(JsonNode f) {
        String title = f.path("title").asText("Inspector finding");
        String sev = f.path("severity").asText("MEDIUM").toUpperCase(Locale.ROOT);
        String resource = firstResource(f);
        String type = f.path("type").asText("");
        String cve = f.path("packageVulnerabilityDetails").path("vulnerabilityId").asText(null);
        if (cve == null || cve.isBlank()) {
            cve = f.path("codeVulnerabilityDetails").path("cwes").path(0).asText(null);
        }
        String pkg = f.path("packageVulnerabilityDetails").path("vulnerablePackages")
                .path(0).path("name").asText("");
        AgentlessAssetBinder.BindResult bind = binder.bind("aws", resource, true);
        String location = bind != null ? bind.asset().getExternalId() : resource;
        Severity severity = mapSev(sev);
        boolean kev = cve != null && threatIntel.isKev(cve);
        Double epss = cve != null ? threatIntel.epss(cve) : null;
        if (bind != null) {
            binder.stampAgentless(bind.asset(), "inspector2", cve, severity.name());
            if (cve != null && !cve.isBlank()) {
                persistHostVuln("aws", bind.asset(), cve, severity.name(),
                        pkg.isBlank() ? "inspector" : pkg, kev);
            }
        }
        String tags = "CNAPP|AGENTLESS|INSPECTOR|"
                + (bind != null ? "BOUND|" + bind.matchReason() : "UNBOUND")
                + (kev ? "|KEV" : "")
                + (bind != null && bind.asset().isPublicExposure() ? "|PUBLIC_ASSET" : "");
        FindingDraft draft = new FindingDraft()
                .setTitle("Agentless: " + title)
                .setDescription(trim(f.path("description").asText("AWS Inspector2 finding")
                        + (type.isBlank() ? "" : " [" + type + "]")
                        + (bind == null ? " (unbound — run CLOUD_INVENTORY)"
                        : " bound via " + bind.matchReason()
                        + (bind.createdStub() ? " [stub asset]" : ""))))
                .setSeverity(severity)
                .setCategory(cve != null ? FindingCategory.CVE : FindingCategory.MISCONFIG)
                .setSubCategory("AGENTLESS_INSPECTOR")
                .setExposure(bind != null && bind.asset().isPublicExposure() ? Exposure.PUBLIC : Exposure.UNKNOWN)
                .setLocation(location)
                .setCveId(cve)
                .setPackageName(pkg.isBlank() ? null : pkg)
                .setKev(kev)
                .setEpss(epss)
                .setComplianceTags(tags)
                .setRemediation(f.path("remediation").path("recommendation").path("text")
                        .asText("Remediate per Inspector recommendation; prioritize if public + KEV."))
                .setEngineUsed("aws-inspector2")
                .setRawTool("aws")
                .setFingerprint("agentless|inspector|" + f.path("findingArn").asText(title));
        if (bind != null && bind.asset().isPublicExposure()
                && (severity == Severity.CRITICAL || severity == Severity.HIGH)) {
            draft.setTitle("Agentless on public asset: " + title);
        }
        return draft;
    }

    private List<FindingDraft> scanAzure() {
        List<FindingDraft> out = new ArrayList<>();
        if (!processRunner.commandExists("az")) {
            out.add(info("Azure CLI missing — Defender for Cloud sync skipped", "Install azure-cli"));
            return out;
        }
        ProcessRunner.ProcessOutcome r = processRunner.run(List.of(
                "az", "security", "assessment", "list", "-o", "json"), 120);
        if (r.stdout() != null && !r.stdout().isBlank()) {
            try {
                JsonNode arr = mapper.readTree(r.stdout());
                int n = 0;
                for (JsonNode a : arr) {
                    if (n++ >= 60) break;
                    String status = a.path("status").path("code").asText("");
                    if ("Healthy".equalsIgnoreCase(status)) continue;
                    String name = a.path("displayName").asText(a.path("name").asText("assessment"));
                    String loc = a.path("resourceDetails").path("id").asText(a.path("id").asText(""));
                    AgentlessAssetBinder.BindResult bind = binder.bind("azure", loc, true);
                    Severity sev = "Unhealthy".equalsIgnoreCase(status) ? Severity.HIGH : Severity.MEDIUM;
                    if (name.toLowerCase(Locale.ROOT).contains("critical")
                            || name.toLowerCase(Locale.ROOT).contains("vulnerability")) {
                        sev = Severity.CRITICAL;
                    }
                    if (bind != null) binder.stampAgentless(bind.asset(), "defender-cloud", null, sev.name());
                    out.add(new FindingDraft()
                            .setTitle("Agentless: " + name)
                            .setDescription(a.path("status").path("description").asText("Defender for Cloud assessment")
                                    + (bind == null ? " (unbound)" : " bound via " + bind.matchReason()))
                            .setSeverity(sev)
                            .setCategory(FindingCategory.MISCONFIG)
                            .setSubCategory("AGENTLESS_DEFENDER_CLOUD")
                            .setExposure(bind != null && bind.asset().isPublicExposure()
                                    ? Exposure.PUBLIC : Exposure.UNKNOWN)
                            .setLocation(bind != null ? bind.asset().getExternalId() : loc)
                            .setComplianceTags("CNAPP|AGENTLESS|DEFENDER_CLOUD|"
                                    + (bind != null ? "BOUND" : "UNBOUND"))
                            .setRemediation("Remediate Azure Security assessment: " + name)
                            .setEngineUsed("az-security")
                            .setRawTool("az")
                            .setFingerprint("agentless|azsec|" + a.path("id").asText(name)));
                }
            } catch (Exception e) {
                out.add(info("Defender for Cloud parse incomplete", e.getMessage()));
            }
        }
        // Security alerts (runtime/agentless signal)
        ProcessRunner.ProcessOutcome alerts = processRunner.run(List.of(
                "az", "security", "alert", "list", "-o", "json"), 90);
        if (alerts.success() && alerts.stdout() != null && !alerts.stdout().isBlank()) {
            try {
                JsonNode arr = mapper.readTree(alerts.stdout());
                int n = 0;
                for (JsonNode a : arr) {
                    if (n++ >= 25) break;
                    String state = a.path("properties").path("status").path("statusCode").asText(
                            a.path("status").asText("Active"));
                    if ("Dismissed".equalsIgnoreCase(state) || "Resolved".equalsIgnoreCase(state)) continue;
                    String name = a.path("properties").path("alertDisplayName").asText(
                            a.path("alertDisplayName").asText("security alert"));
                    String loc = a.path("properties").path("compromisedEntity").asText(
                            a.path("compromisedEntity").asText(""));
                    if (loc.isBlank()) {
                        loc = a.path("properties").path("resourceIdentifiers").path(0)
                                .path("azureResourceId").asText("");
                    }
                    AgentlessAssetBinder.BindResult bind = binder.bind("azure", loc, false);
                    Severity sev = mapSev(a.path("properties").path("severity").asText("MEDIUM"));
                    if (bind != null) binder.stampAgentless(bind.asset(), "defender-alert", null, sev.name());
                    out.add(new FindingDraft()
                            .setTitle("Agentless alert: " + name)
                            .setDescription(a.path("properties").path("description").asText("Defender security alert"))
                            .setSeverity(sev)
                            .setCategory(FindingCategory.MISCONFIG)
                            .setSubCategory("AGENTLESS_DEFENDER_ALERT")
                            .setExposure(bind != null && bind.asset().isPublicExposure()
                                    ? Exposure.PUBLIC : Exposure.UNKNOWN)
                            .setLocation(bind != null ? bind.asset().getExternalId() : loc)
                            .setComplianceTags("CNAPP|AGENTLESS|DEFENDER_ALERT|"
                                    + (bind != null ? "BOUND" : "UNBOUND"))
                            .setRemediation("Triage Defender for Cloud alert: " + name)
                            .setEngineUsed("az-security-alert")
                            .setRawTool("az")
                            .setFingerprint("agentless|azalert|" + a.path("id").asText(name)));
                }
            } catch (Exception ignored) {
            }
        }
        if (out.stream().noneMatch(f -> f.getSubCategory() != null
                && f.getSubCategory().contains("DEFENDER"))) {
            out.add(info("Agentless Azure scan completed — no unhealthy assessments",
                    "Ensure Microsoft Defender for Cloud is enabled."));
        }
        return out;
    }

    private List<FindingDraft> scanGcp(String project) {
        List<FindingDraft> out = new ArrayList<>();
        if (!processRunner.commandExists("gcloud")) {
            out.add(info("gcloud missing — SCC sync skipped", "Install Google Cloud SDK"));
            return out;
        }
        List<String> cmd = new ArrayList<>(List.of(
                "gcloud", "scc", "findings", "list", "organizations/-",
                "--format=json", "--limit=50"));
        if (project != null && !project.isBlank()) {
            cmd = new ArrayList<>(List.of(
                    "gcloud", "scc", "findings", "list", project,
                    "--format=json", "--limit=50"));
        }
        ProcessRunner.ProcessOutcome r = processRunner.run(cmd, 120);
        if (r.stdout() != null && !r.stdout().isBlank()) {
            try {
                JsonNode arr = mapper.readTree(r.stdout());
                int n = 0;
                for (JsonNode f : arr) {
                    if (n++ >= 50) break;
                    JsonNode finding = f.has("finding") ? f.path("finding") : f;
                    String cat = finding.path("category").asText("SCC finding");
                    String sev = finding.path("severity").asText("MEDIUM");
                    String loc = finding.path("resourceName").asText("");
                    String cve = null;
                    JsonNode cveNode = finding.path("vulnerability").path("cve");
                    if (cveNode.isObject()) cve = cveNode.path("id").asText(null);
                    else if (cveNode.isTextual()) cve = cveNode.asText(null);
                    AgentlessAssetBinder.BindResult bind = binder.bind("gcp", loc, true);
                    Severity severity = mapSev(sev);
                    boolean kev = cve != null && threatIntel.isKev(cve);
                    if (bind != null) {
                        binder.stampAgentless(bind.asset(), "scc", cve, severity.name());
                        if (cve != null && !cve.isBlank()) {
                            persistHostVuln("gcp", bind.asset(), cve, severity.name(), "scc", kev);
                        }
                    }
                    out.add(new FindingDraft()
                            .setTitle("Agentless: " + cat)
                            .setDescription(finding.path("description").asText("Security Command Center finding")
                                    + (bind == null ? " (unbound)" : " bound via " + bind.matchReason()))
                            .setSeverity(severity)
                            .setCategory(cve != null ? FindingCategory.CVE : FindingCategory.MISCONFIG)
                            .setSubCategory("AGENTLESS_SCC")
                            .setExposure(bind != null && bind.asset().isPublicExposure()
                                    ? Exposure.PUBLIC : Exposure.UNKNOWN)
                            .setLocation(bind != null ? bind.asset().getExternalId() : loc)
                            .setCveId(cve)
                            .setKev(kev)
                            .setEpss(cve != null ? threatIntel.epss(cve) : null)
                            .setComplianceTags("CNAPP|AGENTLESS|SCC|"
                                    + (bind != null ? "BOUND" : "UNBOUND") + (kev ? "|KEV" : ""))
                            .setRemediation("Review SCC finding category " + cat)
                            .setEngineUsed("gcloud-scc")
                            .setRawTool("gcloud")
                            .setFingerprint("agentless|scc|" + finding.path("name").asText(cat)));
                }
            } catch (Exception e) {
                out.add(info("SCC parse incomplete", e.getMessage()));
            }
        }
        if (out.stream().noneMatch(f -> f.getSubCategory() != null && f.getSubCategory().contains("SCC"))) {
            out.add(info("Agentless GCP scan completed — no SCC findings (or SCC not configured)",
                    "Enable Security Command Center and grant findings.list."));
        }
        return out;
    }

    private void persistHostVuln(String provider, CloudAssetEntity asset, String cve, String severity,
                                 String product, boolean exploited) {
        String host = asset.getName() == null ? asset.getExternalId() : asset.getName();
        if (host == null || host.isBlank()) return;
        // also index by external id for AttackPathRanker hostname lookups
        upsertHostVuln(provider, host, asset.getExternalId(), cve, severity, product, exploited);
        if (asset.getExternalId() != null && !asset.getExternalId().equalsIgnoreCase(host)) {
            upsertHostVuln(provider, asset.getExternalId(), asset.getExternalId(), cve, severity, product, exploited);
        }
    }

    private void upsertHostVuln(String provider, String hostname, String deviceId, String cve,
                                String severity, String product, boolean exploited) {
        HostVulnEntity hv = hostVulnRepository.findByProviderAndHostnameAndCveId(provider, hostname, cve)
                .orElseGet(HostVulnEntity::new);
        if (hv.getId() == null) hv.setId(UUID.randomUUID());
        hv.setProvider(provider);
        hv.setHostname(hostname);
        hv.setDeviceId(deviceId);
        hv.setCveId(cve);
        hv.setSeverity(severity);
        hv.setProduct(product);
        hv.setExploited(exploited);
        hostVulnRepository.save(hv);
    }

    private static String firstResource(JsonNode f) {
        JsonNode resources = f.path("resources");
        if (resources.isArray() && !resources.isEmpty()) {
            JsonNode res = resources.get(0);
            // Prefer full ECR repository URI@digest so Phase B binder can join digests
            JsonNode ecr = res.path("details").path("awsEcrContainerImage");
            if (!ecr.isMissingNode() && !ecr.isNull()) {
                String hash = ecr.path("imageHash").asText("");
                if (hash.isBlank()) hash = ecr.path("imageDigest").asText("");
                String registry = ecr.path("registry").asText("");
                String repo = ecr.path("repositoryName").asText("");
                if (!hash.isBlank() && !hash.toLowerCase(Locale.ROOT).startsWith("sha256:")) {
                    hash = "sha256:" + hash;
                }
                if (!registry.isBlank() && !repo.isBlank() && !hash.isBlank()) {
                    return registry + "/" + repo + "@" + hash.toLowerCase(Locale.ROOT);
                }
                if (!hash.isBlank()) return hash.toLowerCase(Locale.ROOT);
            }
            String id = res.path("id").asText("");
            if (id.isBlank()) id = res.path("details").path("awsEc2Instance").path("instanceId").asText("");
            if (id.isBlank()) id = res.path("details").path("awsLambdaFunction").path("functionArn").asText("");
            if (!id.isBlank()) return id;
            return res.asText("");
        }
        return f.path("findingArn").asText("");
    }

    private static String regionOrProject(String target) {
        if (target.contains(":")) return target.substring(target.indexOf(':') + 1);
        return target.startsWith("gcp") ? "" : "us-east-1";
    }

    private static Severity mapSev(String sev) {
        return switch (sev.toUpperCase(Locale.ROOT)) {
            case "CRITICAL", "CRITICALITY_CRITICAL" -> Severity.CRITICAL;
            case "HIGH", "CRITICALITY_HIGH" -> Severity.HIGH;
            case "LOW", "CRITICALITY_LOW" -> Severity.LOW;
            case "INFO", "INFORMATIONAL" -> Severity.INFO;
            default -> Severity.MEDIUM;
        };
    }

    private static String trim(String s) {
        if (s == null) return "";
        return s.length() <= 2000 ? s : s.substring(0, 2000) + "…";
    }

    private FindingDraft info(String title, String desc) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setSubCategory("AGENTLESS")
                .setEngineUsed("builtin-agentless@0.3")
                .setRawTool("builtin-agentless")
                .setFingerprint("agentless|info|" + title);
    }
}
