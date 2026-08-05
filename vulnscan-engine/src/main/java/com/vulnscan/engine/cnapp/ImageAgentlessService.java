package com.vulnscan.engine.cnapp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.HostVulnEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.correlate.ThreatIntelService;
import com.vulnscan.engine.external.ChainguardCatalogSyncService;
import com.vulnscan.engine.external.ProcessRunner;
import com.vulnscan.engine.tenant.TenantAssets;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Phase B image agentless engine: registry digest discovery (ECR/ACR/GAR),
 * workload→digest binding, SBOM/CVE join, HostVuln index, deployment fan-out.
 */
@Service
public class ImageAgentlessService {

    private static final Pattern DIGEST = Pattern.compile("(?i)(sha256:[a-f0-9]{12,64})");
    private static final Pattern CVE = Pattern.compile("(?i)(CVE-\\d{4}-\\d{4,})");

    private final ProcessRunner processRunner;
    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final SbomRepository sbomRepository;
    private final FindingRepository findingRepository;
    private final HostVulnRepository hostVulnRepository;
    private final ThreatIntelService threatIntel;
    private final ChainguardCatalogSyncService chainguardCatalogSync;
    private final ObjectMapper mapper = new ObjectMapper();

    public ImageAgentlessService(ProcessRunner processRunner,
                                 CloudAssetRepository assetRepository,
                                 CloudAssetEdgeRepository edgeRepository,
                                 SbomRepository sbomRepository,
                                 FindingRepository findingRepository,
                                 HostVulnRepository hostVulnRepository,
                                 ThreatIntelService threatIntel,
                                 ChainguardCatalogSyncService chainguardCatalogSync) {
        this.processRunner = processRunner;
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.sbomRepository = sbomRepository;
        this.findingRepository = findingRepository;
        this.hostVulnRepository = hostVulnRepository;
        this.threatIntel = threatIntel;
        this.chainguardCatalogSync = chainguardCatalogSync;
    }

    @Transactional
    public List<FindingDraft> scan(String target, String profile) {
        String lower = target == null ? "aws" : target.toLowerCase(Locale.ROOT).trim();
        List<FindingDraft> out = new ArrayList<>();
        SyncStats stats = new SyncStats();

        if (lower.startsWith("azure")) {
            out.addAll(discoverAcr(stats));
        } else if (lower.startsWith("gcp")) {
            out.addAll(discoverGar(regionOrProject(lower), stats));
        } else {
            out.addAll(discoverEcr(regionOrProject(lower), profile, stats));
        }

        out.addAll(bindWorkloadDigests(stats));
        out.addAll(joinSboms(stats));
        out.addAll(joinStoredFindings(stats));
        out.addAll(fanOutVulnerableDeployments(stats));

        out.add(new FindingDraft()
                .setTitle("Image agentless sync summary")
                .setDescription("registryImages=" + stats.registryImages
                        + " workloadsBound=" + stats.workloadsBound
                        + " sbomLinks=" + stats.sbomLinks
                        + " cveJoins=" + stats.cveJoins
                        + " kev=" + stats.kev
                        + " fanOut=" + stats.fanOut
                        + " edges=" + stats.edges)
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setSubCategory("IMAGE_AGENTLESS_SUMMARY")
                .setComplianceTags("CNAPP|IMAGE_AGENTLESS|PHASE_B")
                .setEngineUsed("builtin-image-agentless@0.1")
                .setRawTool("builtin-image-agentless")
                .setFingerprint("image-agentless|summary|" + lower + "|" + stats.registryImages
                        + "|" + stats.cveJoins));
        return out;
    }

    public Map<String, Object> summary() {
        return summary(null);
    }

    public Map<String, Object> summary(UUID tenantId) {
        List<CloudAssetEntity> assets = TenantAssets.list(assetRepository, tenantId);
        java.util.Set<UUID> assetIds = new LinkedHashSet<>();
        for (CloudAssetEntity a : assets) assetIds.add(a.getId());
        List<CloudAssetEdgeEntity> edges = edgeRepository.findAll().stream()
                .filter(e -> assetIds.contains(e.getFromAssetId()) && assetIds.contains(e.getToAssetId()))
                .toList();
        int images = 0;
        int stamped = 0;
        int critical = 0;
        int deployed = 0;
        int publicDeployed = 0;
        Set<String> digests = new LinkedHashSet<>();
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        for (CloudAssetEntity a : assets) {
            byId.put(a.getId(), a);
            if (!ImageIdentity.looksLikeImageAsset(a.getAssetType(), a.getExternalId(), a.getMetadataJson())) {
                continue;
            }
            images++;
            String dig = digestOf(a);
            if (!dig.isBlank()) digests.add(dig);
            String tags = a.getTagsJson() == null ? "" : a.getTagsJson();
            if (tags.contains("\"imageAgentless\"") || tags.contains("imageCveCount")) {
                stamped++;
                if (tags.toLowerCase(Locale.ROOT).contains("\"lastimageseverity\":\"critical\"")) critical++;
            }
        }
        Map<String, Integer> digestDeployments = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edges) {
            if (!"uses-image".equals(e.getRelation())) continue;
            CloudAssetEntity img = byId.get(e.getToAssetId());
            CloudAssetEntity wl = byId.get(e.getFromAssetId());
            if (img == null || wl == null) continue;
            String dig = digestOf(img);
            if (dig.isBlank()) continue;
            digestDeployments.merge(dig, 1, Integer::sum);
            deployed++;
            if (wl.isPublicExposure()) publicDeployed++;
        }
        int sbomWithDigest = 0;
        for (SbomEntity s : sbomRepository.findAll()) {
            if (s.getImageDigest() != null && !s.getImageDigest().isBlank()) sbomWithDigest++;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("containerImages", images);
        m.put("uniqueDigests", digests.size());
        m.put("imageAgentlessStamped", stamped);
        m.put("criticalImageAssets", critical);
        m.put("usesImageEdges", deployed);
        m.put("publicWorkloadImageEdges", publicDeployed);
        m.put("sbomsWithDigest", sbomWithDigest);
        m.put("topDeployedDigests", digestDeployments.entrySet().stream()
                .sorted((a, b) -> Integer.compare(b.getValue(), a.getValue()))
                .limit(15)
                .map(e -> Map.<String, Object>of("digest", e.getKey(), "workloads", e.getValue()))
                .toList());
        m.put("mode", "registry-cli+sbom+findings");
        m.put("engines", List.of("ecr", "acr", "artifact-registry", "sbom", "inspector-ecr", "trivy-findings"));
        m.put("tenantId", tenantId == null ? null : tenantId.toString());
        return m;
    }

    public Map<String, Object> imageDetail(String digestOrId) {
        return imageDetail(digestOrId, null);
    }

    public Map<String, Object> imageDetail(String digestOrId, UUID tenantId) {
        Map<String, Object> m = new LinkedHashMap<>();
        Optional<String> digOpt = ImageIdentity.extractDigest(digestOrId);
        CloudAssetEntity image = null;
        if (digOpt.isPresent()) {
            String dig = digOpt.get();
            for (CloudAssetEntity a : TenantAssets.list(assetRepository, tenantId)) {
                if (digestOf(a).equalsIgnoreCase(dig) || dig.equalsIgnoreCase(a.getExternalId())) {
                    image = a;
                    break;
                }
            }
        } else {
            try {
                image = assetRepository.findById(UUID.fromString(digestOrId)).orElse(null);
            } catch (Exception ignored) {
            }
        }
        if (image == null || !TenantScope.visible(image.getTenantId(), tenantId)) {
            m.put("found", false);
            return m;
        }
        String dig = digestOf(image);
        m.put("found", true);
        m.put("assetId", image.getId().toString());
        m.put("digest", dig);
        m.put("name", image.getName());
        m.put("provider", image.getProvider());
        m.put("region", image.getRegion());
        m.put("accountId", image.getAccountId());
        m.put("tags", image.getTagsJson());
        m.put("metadata", image.getMetadataJson());
        List<Map<String, Object>> workloads = new ArrayList<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!"uses-image".equals(e.getRelation())) continue;
            if (!image.getId().equals(e.getToAssetId())) continue;
            assetRepository.findById(e.getFromAssetId()).ifPresent(wl -> {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("id", wl.getId().toString());
                row.put("type", wl.getAssetType());
                row.put("name", wl.getName());
                row.put("public", wl.isPublicExposure());
                row.put("provider", wl.getProvider());
                workloads.add(row);
            });
        }
        m.put("workloads", workloads);
        m.put("workloadCount", workloads.size());
        List<Map<String, Object>> cves = new ArrayList<>();
        for (String host : List.of(dig, image.getExternalId(), image.getName())) {
            if (host == null || host.isBlank()) continue;
            for (HostVulnEntity hv : hostVulnRepository.findByHostnameIgnoreCase(host)) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("cve", hv.getCveId());
                row.put("severity", hv.getSeverity());
                row.put("product", hv.getProduct());
                row.put("kev", hv.isExploited());
                cves.add(row);
            }
        }
        m.put("cves", cves.stream().distinct().limit(80).toList());
        List<Map<String, Object>> sboms = new ArrayList<>();
        for (SbomEntity s : sbomRepository.findAll()) {
            if (s.getImageDigest() == null) continue;
            if (!s.getImageDigest().equalsIgnoreCase(dig)
                    && (s.getLinkedAssetId() == null || !s.getLinkedAssetId().equals(image.getId()))) {
                continue;
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", s.getId().toString());
            row.put("target", s.getTarget());
            row.put("format", s.getFormat());
            row.put("linkedAssetId", s.getLinkedAssetId() == null ? null : s.getLinkedAssetId().toString());
            sboms.add(row);
        }
        m.put("sboms", sboms);
        return m;
    }

    private List<FindingDraft> discoverEcr(String region, String profile, SyncStats stats) {
        List<FindingDraft> out = new ArrayList<>();
        if (!processRunner.commandExists("aws")) {
            out.add(info("AWS CLI missing — ECR image discovery skipped", "Install awscli"));
            return out;
        }
        JsonNode repos = awsJson(region, profile, List.of("ecr", "describe-repositories", "--max-results", "40"));
        if (repos == null) {
            out.add(info("ECR repositories unavailable", "Grant ecr:DescribeRepositories or enable ECR"));
            return out;
        }
        int repoN = 0;
        for (JsonNode repo : repos.path("repositories")) {
            if (repoN++ >= 25) break;
            String name = repo.path("repositoryName").asText("");
            String uri = repo.path("repositoryUri").asText(name);
            String arn = repo.path("repositoryArn").asText(uri);
            UUID repoId = upsertImage("aws", "container-registry", arn, name, region,
                    accountFromArn(arn), false,
                    meta("ecr-repo", name, uri, null, null, repo));
                linkContains(repoId);

            JsonNode imgs = awsJson(region, profile, List.of(
                    "ecr", "describe-images", "--repository-name", name,
                    "--filter", "tagStatus=ANY", "--max-results", "40"));
            if (imgs == null) continue;
            int imgN = 0;
            for (JsonNode d : imgs.path("imageDetails")) {
                if (imgN++ >= 20) break;
                String digest = d.path("imageDigest").asText("").toLowerCase(Locale.ROOT);
                if (digest.isBlank()) continue;
                List<String> tags = new ArrayList<>();
                for (JsonNode t : d.path("imageTags")) tags.add(t.asText());
                String display = uri + (tags.isEmpty() ? "@" + digest : ":" + tags.get(0));
                UUID imgId = upsertImage("aws", "container-image", digest, display, region,
                        accountFromArn(arn), false,
                        meta("ecr-image", name, uri, digest, tags, d));
                link(repoId, imgId, "contains-image");
                stampRegistry(imgId, "ecr", digest);
                stats.registryImages++;
                stats.edges++;
            }
        }
        out.add(info("ECR discovery indexed " + stats.registryImages + " image digests",
                "Repositories crawled with describe-images; digests linked as container-image assets."));
        return out;
    }

    private List<FindingDraft> discoverAcr(SyncStats stats) {
        List<FindingDraft> out = new ArrayList<>();
        if (!processRunner.commandExists("az")) {
            out.add(info("Azure CLI missing — ACR discovery skipped", "Install az cli"));
            return out;
        }
        JsonNode registries = azJson(List.of("acr", "list", "-o", "json"));
        if (registries == null || !registries.isArray()) {
            out.add(info("ACR list unavailable", "az acr list failed or empty"));
            return out;
        }
        for (JsonNode reg : registries) {
            String login = reg.path("loginServer").asText(reg.path("name").asText(""));
            String name = reg.path("name").asText(login);
            String id = reg.path("id").asText(login);
            String loc = reg.path("location").asText("");
            UUID regId = upsertImage("azure", "container-registry", id, name, loc, "", false,
                    meta("acr", name, login, null, null, reg));
            JsonNode repos = azJson(List.of("acr", "repository", "list", "--name", name, "-o", "json"));
            if (repos == null || !repos.isArray()) continue;
            int rN = 0;
            for (JsonNode r : repos) {
                if (rN++ >= 30) break;
                String repo = r.isTextual() ? r.asText() : r.path("name").asText("");
                if (repo.isBlank()) continue;
                JsonNode manifests = azJson(List.of("acr", "manifest", "list-metadata",
                        "--name", name, "--repository", repo, "-o", "json"));
                if (manifests == null || !manifests.isArray()) continue;
                int mN = 0;
                for (JsonNode man : manifests) {
                    if (mN++ >= 15) break;
                    String digest = man.path("digest").asText("").toLowerCase(Locale.ROOT);
                    if (digest.isBlank()) digest = man.path("Digest").asText("").toLowerCase(Locale.ROOT);
                    if (digest.isBlank()) continue;
                    List<String> tags = new ArrayList<>();
                    for (JsonNode t : man.path("tags")) tags.add(t.asText());
                    String display = login + "/" + repo + (tags.isEmpty() ? "@" + digest : ":" + tags.get(0));
                    UUID imgId = upsertImage("azure", "container-image", digest, display, loc, "", false,
                            meta("acr-image", repo, login, digest, tags, man));
                    link(regId, imgId, "contains-image");
                    stampRegistry(imgId, "acr", digest);
                    stats.registryImages++;
                    stats.edges++;
                }
            }
        }
        out.add(info("ACR discovery indexed " + stats.registryImages + " image digests",
                "Login servers → repositories → manifest digests."));
        return out;
    }

    private List<FindingDraft> discoverGar(String project, SyncStats stats) {
        List<FindingDraft> out = new ArrayList<>();
        if (!processRunner.commandExists("gcloud")) {
            out.add(info("gcloud missing — Artifact Registry discovery skipped", "Install gcloud SDK"));
            return out;
        }
        List<String> repoCmd = new ArrayList<>(List.of("gcloud", "artifacts", "repositories", "list",
                "--format=json"));
        if (project != null && !project.isBlank()) {
            repoCmd.add("--project");
            repoCmd.add(project);
        }
        JsonNode repos = gcloudJson(repoCmd);
        if (repos == null || !repos.isArray()) {
            out.add(info("Artifact Registry repositories unavailable", "Enable Artifact Registry API"));
            return out;
        }
        for (JsonNode repo : repos) {
            String fullName = repo.path("name").asText(""); // projects/p/locations/l/repositories/r
            String format = repo.path("format").asText("");
            if (!format.isBlank() && !format.toUpperCase(Locale.ROOT).contains("DOCKER")) continue;
            String[] parts = fullName.split("/");
            if (parts.length < 6) continue;
            String loc = parts[3];
            String repoName = parts[5];
            String proj = parts[1];
            UUID regId = upsertImage("gcp", "container-registry", fullName, repoName, loc, proj, false,
                    meta("gar-repo", repoName, fullName, null, null, repo));
            List<String> pkgCmd = new ArrayList<>(List.of("gcloud", "artifacts", "docker", "images", "list",
                    loc + "-docker.pkg.dev/" + proj + "/" + repoName,
                    "--include-tags", "--format=json", "--limit=40"));
            if (!proj.isBlank()) {
                pkgCmd.add("--project");
                pkgCmd.add(proj);
            }
            JsonNode images = gcloudJson(pkgCmd);
            if (images == null || !images.isArray()) continue;
            int n = 0;
            for (JsonNode img : images) {
                if (n++ >= 30) break;
                String packageName = img.path("package").asText(img.path("name").asText(""));
                String digest = img.path("version").asText("");
                if (!digest.toLowerCase(Locale.ROOT).startsWith("sha256:")) {
                    digest = ImageIdentity.extractDigest(img.toString()).orElse("");
                } else {
                    digest = digest.toLowerCase(Locale.ROOT);
                }
                if (digest.isBlank()) continue;
                List<String> tags = new ArrayList<>();
                for (JsonNode t : img.path("tags")) tags.add(t.asText());
                String display = packageName.isBlank() ? digest : packageName + "@" + digest;
                UUID imgId = upsertImage("gcp", "container-image", digest, display, loc, proj, false,
                        meta("gar-image", repoName, packageName, digest, tags, img));
                link(regId, imgId, "contains-image");
                stampRegistry(imgId, "artifact-registry", digest);
                stats.registryImages++;
                stats.edges++;
            }
        }
        out.add(info("GAR discovery indexed " + stats.registryImages + " image digests",
                "Artifact Registry docker images listed with digests."));
        return out;
    }

    private List<FindingDraft> bindWorkloadDigests(SyncStats stats) {
        List<FindingDraft> out = new ArrayList<>();
        Map<String, CloudAssetEntity> imageByDigest = indexImagesByDigest();
        for (CloudAssetEntity wl : TenantAssets.list(assetRepository)) {
            String type = wl.getAssetType() == null ? "" : wl.getAssetType().toLowerCase(Locale.ROOT);
            if (!(type.contains("ecs") || type.contains("lambda") || type.contains("k8s")
                    || type.contains("run") || type.contains("aks") || type.contains("eks")
                    || type.contains("gke") || type.contains("webapp") || type.contains("function"))) {
                // still parse metadata for any workload carrying imageDigest
            }
            Set<String> digests = digestsFromAsset(wl);
            if (digests.isEmpty()) continue;
            boolean bound = false;
            for (String dig : digests) {
                CloudAssetEntity img = imageByDigest.get(dig);
                if (img == null) {
                    img = ensureImageAsset(wl.getProvider(), dig, wl.getRegion(), wl.getAccountId(),
                            wl.getName() + "@" + dig);
                    imageByDigest.put(dig, img);
                }
                if (link(wl.getId(), img.getId(), "uses-image")) {
                    stats.edges++;
                    bound = true;
                }
                // also stamp workload with digest pointer
                mergeTag(wl, "usesImageDigest", dig);
            }
            if (bound) stats.workloadsBound++;
        }
        out.add(info("Workload→digest binding: " + stats.workloadsBound + " workloads",
                "uses-image edges ensured from inventory metadata / existing digests."));
        return out;
    }

    private List<FindingDraft> joinSboms(SyncStats stats) {
        List<FindingDraft> out = new ArrayList<>();
        Map<String, CloudAssetEntity> images = indexImagesByDigest();
        for (SbomEntity sbom : sbomRepository.findAll()) {
            String dig = sbom.getImageDigest();
            if (dig == null || dig.isBlank()) {
                dig = ImageIdentity.extractDigest(sbom.getTarget() == null ? "" : sbom.getTarget())
                        .or(() -> ImageIdentity.extractDigest(sbom.getContent() == null ? "" : sbom.getContent()))
                        .orElse("");
                if (!dig.isBlank()) {
                    sbom.setImageDigest(dig);
                }
            }
            if (dig == null || dig.isBlank()) continue;
            dig = dig.toLowerCase(Locale.ROOT);
            CloudAssetEntity img = images.get(dig);
            if (img == null) {
                img = ensureImageAsset("aws", dig, "", "", sbom.getTarget() == null ? dig : sbom.getTarget());
                images.put(dig, img);
            }
            sbom.setLinkedAssetId(img.getId());
            sbomRepository.save(sbom);
            stats.sbomLinks++;

            // Pull CVEs already attributed to this digest from findings
            int cves = joinCvesForDigest(img, dig, "sbom", stats, out);
            stampImage(img, "sbom", dig, cves > 0 ? "HIGH" : "INFO", cves, 0);
        }
        out.add(info("SBOM↔image join: " + stats.sbomLinks + " SBOMs linked",
                "imageDigest + linkedAssetId persisted; CVEs indexed on image HostVuln."));
        return out;
    }

    private List<FindingDraft> joinStoredFindings(SyncStats stats) {
        List<FindingDraft> out = new ArrayList<>();
        Map<String, CloudAssetEntity> images = indexImagesByDigest();
        int scanned = 0;
        for (FindingEntity f : findingRepository.findAll()) {
            if (scanned++ >= 1500) break;
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String blob = (f.getLocation() == null ? "" : f.getLocation()) + " "
                    + (f.getTitle() == null ? "" : f.getTitle()) + " "
                    + (f.getRawEvidence() == null ? "" : f.getRawEvidence()) + " "
                    + (f.getPackageName() == null ? "" : f.getPackageName());
            Optional<String> dig = ImageIdentity.extractDigest(blob);
            if (dig.isEmpty()) {
                // ECR-style refs without digest still bind to registry image name
                Optional<ImageIdentity.Ref> ref = ImageIdentity.parse(blob);
                if (ref.isEmpty() || ref.get().digest() == null) continue;
                dig = Optional.of(ref.get().digest());
            }
            String digest = dig.get().toLowerCase(Locale.ROOT);
            CloudAssetEntity img = images.get(digest);
            if (img == null) {
                String provider = guessProvider(blob);
                img = ensureImageAsset(provider, digest, "", "",
                        f.getLocation() == null ? digest : f.getLocation());
                images.put(digest, img);
            }
            String cve = f.getCveId();
            if (cve == null || cve.isBlank()) {
                Matcher m = CVE.matcher(blob);
                if (m.find()) cve = m.group(1).toUpperCase(Locale.ROOT);
            }
            if (cve == null || cve.isBlank()) continue;
            Severity sev = f.getSeverity() == null ? Severity.MEDIUM : f.getSeverity();
            boolean kev = threatIntel.isKev(cve);
            persistImageVuln(img, cve, sev.name(),
                    f.getPackageName() == null ? "image-finding" : f.getPackageName(), kev);
            stampImage(img, sourceOf(f), digest, sev.name(), 1, kev ? 1 : 0);
            stats.cveJoins++;
            if (kev) stats.kev++;

            // Emit bound finding draft for this sync
            out.add(new FindingDraft()
                    .setTitle("Image CVE bound: " + cve + " @ " + shortDig(digest))
                    .setDescription("Finding joined to container-image asset; workloads using this digest inherit path risk.")
                    .setSeverity(sev)
                    .setCategory(FindingCategory.CVE)
                    .setSubCategory("IMAGE_AGENTLESS_CVE")
                    .setCveId(cve)
                    .setKev(kev)
                    .setEpss(threatIntel.epss(cve))
                    .setPackageName(f.getPackageName())
                    .setLocation(digest)
                    .setComplianceTags("CNAPP|IMAGE_AGENTLESS|BOUND" + (kev ? "|KEV" : ""))
                    .setRemediation(appendBaseImageHint(
                            "Rebuild/repave image; retag digest on workloads (ECS/K8s/Lambda).",
                            img.getName() == null ? digest : img.getName()))
                    .setEngineUsed("builtin-image-agentless@0.1")
                    .setRawTool("builtin-image-agentless")
                    .setFingerprint("image-agentless|cve|" + digest + "|" + cve));
            if (out.size() >= 80) break;
        }
        out.add(info("Stored finding→image joins: " + stats.cveJoins,
                "Open findings with sha256/registry refs bound to digests + HostVuln."));
        return out;
    }

    private List<FindingDraft> fanOutVulnerableDeployments(SyncStats stats) {
        List<FindingDraft> out = new ArrayList<>();
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        for (CloudAssetEntity a : TenantAssets.list(assetRepository)) byId.put(a.getId(), a);

        Map<UUID, List<CloudAssetEntity>> imageWorkloads = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!"uses-image".equals(e.getRelation())) continue;
            CloudAssetEntity img = byId.get(e.getToAssetId());
            CloudAssetEntity wl = byId.get(e.getFromAssetId());
            if (img == null || wl == null) continue;
            imageWorkloads.computeIfAbsent(img.getId(), k -> new ArrayList<>()).add(wl);
        }

        for (Map.Entry<UUID, List<CloudAssetEntity>> e : imageWorkloads.entrySet()) {
            CloudAssetEntity img = byId.get(e.getKey());
            if (img == null) continue;
            String dig = digestOf(img);
            if (dig.isBlank()) continue;
            List<HostVulnEntity> vulns = new ArrayList<>();
            vulns.addAll(hostVulnRepository.findByHostnameIgnoreCase(dig));
            if (img.getName() != null) vulns.addAll(hostVulnRepository.findByHostnameIgnoreCase(img.getName()));
            long crit = vulns.stream().filter(v -> "CRITICAL".equalsIgnoreCase(v.getSeverity())
                    || "HIGH".equalsIgnoreCase(v.getSeverity())).count();
            long kev = vulns.stream().filter(HostVulnEntity::isExploited).count();
            if (crit == 0 && kev == 0) continue;
            String tags = img.getTagsJson() == null ? "" : img.getTagsJson();
            if (!tags.contains("imageAgentless") && !tags.contains("imageCveCount")) continue;

            for (CloudAssetEntity wl : e.getValue()) {
                boolean pub = wl.isPublicExposure();
                Severity sev = kev > 0 || (pub && crit > 0) ? Severity.CRITICAL
                        : crit > 0 ? Severity.HIGH : Severity.MEDIUM;
                out.add(new FindingDraft()
                        .setTitle((pub ? "Public " : "") + "workload runs vulnerable image: "
                                + wl.getName() + " → " + shortDig(dig))
                        .setDescription("Workload " + wl.getAssetType() + " uses digest with "
                                + crit + " HIGH/CRITICAL CVE(s), kev=" + kev
                                + ". Image agentless join feeds attack-path scoring.")
                        .setSeverity(sev)
                        .setCategory(FindingCategory.CORRELATION)
                        .setSubCategory("IMAGE_AGENTLESS_DEPLOYED_CVE")
                        .setLocation(wl.getExternalId() + "|" + dig)
                        .setComplianceTags("CNAPP|IMAGE_AGENTLESS|FANOUT" + (pub ? "|PUBLIC" : "")
                                + (kev > 0 ? "|KEV" : ""))
                        .setRemediation(appendBaseImageHint(
                                "Patch base image, rebuild, roll digest to " + wl.getAssetType()
                                        + "; restrict public exposure until remediated.",
                                img.getName() == null ? dig : img.getName()))
                        .setEngineUsed("builtin-image-agentless@0.1")
                        .setRawTool("builtin-image-agentless")
                        .setFingerprint("image-agentless|fanout|" + wl.getId() + "|" + dig));
                // stamp workload so path ranker sees image risk without walking edge
                mergeTag(wl, "runsVulnerableImage", true);
                mergeTag(wl, "vulnerableImageDigest", dig);
                if (kev > 0) mergeTag(wl, "runsKevImage", true);
                stats.fanOut++;
                if (stats.fanOut >= 40) break;
            }
            if (stats.fanOut >= 40) break;
        }
        return out;
    }

    private int joinCvesForDigest(CloudAssetEntity img, String dig, String source,
                                  SyncStats stats, List<FindingDraft> out) {
        int n = 0;
        int scanned = 0;
        for (FindingEntity f : findingRepository.findAll()) {
            if (scanned++ >= 800) break;
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String blob = (f.getLocation() == null ? "" : f.getLocation()) + " "
                    + (f.getTitle() == null ? "" : f.getTitle());
            if (!blob.toLowerCase(Locale.ROOT).contains(dig.substring(0, Math.min(dig.length(), 18)))) {
                continue;
            }
            String cve = f.getCveId();
            if (cve == null || cve.isBlank()) continue;
            boolean kev = threatIntel.isKev(cve);
            Severity sev = f.getSeverity() == null ? Severity.MEDIUM : f.getSeverity();
            persistImageVuln(img, cve, sev.name(),
                    f.getPackageName() == null ? source : f.getPackageName(), kev);
            stats.cveJoins++;
            if (kev) stats.kev++;
            n++;
        }
        return n;
    }

    private Map<String, CloudAssetEntity> indexImagesByDigest() {
        Map<String, CloudAssetEntity> m = new LinkedHashMap<>();
        for (CloudAssetEntity a : TenantAssets.list(assetRepository)) {
            String dig = digestOf(a);
            if (!dig.isBlank()) m.putIfAbsent(dig.toLowerCase(Locale.ROOT), a);
        }
        return m;
    }

    private static Set<String> digestsFromAsset(CloudAssetEntity a) {
        Set<String> out = new LinkedHashSet<>();
        String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson();
        String tags = a.getTagsJson() == null ? "" : a.getTagsJson();
        String blob = meta + " " + tags + " " + (a.getExternalId() == null ? "" : a.getExternalId());
        Matcher m = DIGEST.matcher(blob);
        while (m.find()) out.add(m.group(1).toLowerCase(Locale.ROOT));
        ImageIdentity.extractDigest(a.getExternalId()).ifPresent(d -> out.add(d.toLowerCase(Locale.ROOT)));
        return out;
    }

    private static String digestOf(CloudAssetEntity a) {
        if (a == null) return "";
        return ImageIdentity.extractDigest(a.getExternalId())
                .or(() -> ImageIdentity.extractDigest(a.getMetadataJson()))
                .or(() -> ImageIdentity.extractDigest(a.getName()))
                .orElse(a.getExternalId() != null
                        && a.getExternalId().toLowerCase(Locale.ROOT).startsWith("sha256:")
                        ? a.getExternalId().toLowerCase(Locale.ROOT) : "");
    }

    private CloudAssetEntity ensureImageAsset(String provider, String digest, String region,
                                              String account, String name) {
        String p = provider == null || provider.isBlank() ? "aws" : provider.toLowerCase(Locale.ROOT);
        String dig = digest.toLowerCase(Locale.ROOT);
        return TenantAssets.find(assetRepository, p, dig).orElseGet(() -> {
            CloudAssetEntity e = new CloudAssetEntity();
            e.setId(UUID.randomUUID());
            e.setTenantId(TenantScope.writeKey());
            e.setProvider(p);
            e.setAssetType("container-image");
            e.setExternalId(dig);
            e.setName(name == null || name.isBlank() ? dig : name);
            e.setRegion(region == null ? "" : region);
            e.setAccountId(account == null ? "" : account);
            e.setMetadataJson("{\"imageDigest\":\"" + dig + "\",\"imageAgentlessStub\":true}");
            e.setLastSeenAt(Instant.now());
            return assetRepository.save(e);
        });
    }

    private UUID upsertImage(String provider, String type, String externalId, String name,
                             String region, String account, boolean pub, String meta) {
        CloudAssetEntity e = TenantAssets.find(assetRepository, provider, externalId)
                .orElseGet(CloudAssetEntity::new);
        if (e.getId() == null) e.setId(UUID.randomUUID());
        e.setTenantId(TenantScope.writeKey());
        e.setProvider(provider);
        e.setAssetType(type);
        e.setExternalId(externalId);
        e.setName(name);
        e.setRegion(region == null ? "" : region);
        e.setAccountId(account == null ? "" : account);
        e.setPublicExposure(pub);
        e.setMetadataJson(meta == null ? "{}" : meta.substring(0, Math.min(meta.length(), 8000)));
        e.setLastSeenAt(Instant.now());
        return assetRepository.save(e).getId();
    }

    private void stampRegistry(UUID imgId, String source, String digest) {
        assetRepository.findById(imgId).ifPresent(img -> stampImage(img, source, digest, "INFO", 0, 0));
    }

    private void stampImage(CloudAssetEntity asset, String source, String digest,
                            String severity, int cveDelta, int kevDelta) {
        if (asset == null) return;
        Map<String, Object> tags = readTags(asset);
        tags.put("imageAgentless", true);
        tags.put("imageAgentlessSource", source);
        int count = intTag(tags.get("imageCveCount")) + cveDelta;
        int kev = intTag(tags.get("imageKevCount")) + kevDelta;
        tags.put("imageCveCount", count);
        tags.put("imageKevCount", kev);
        if (digest != null) tags.put("imageDigest", digest);
        if (severity != null && !"INFO".equalsIgnoreCase(severity)) {
            tags.put("lastImageSeverity", severity);
            tags.put("lastImageCveAt", Instant.now().toString());
        }
        tags.put("imageAgentlessBoundAt", Instant.now().toString());
        writeTags(asset, tags);
    }

    private void mergeTag(CloudAssetEntity asset, String key, Object value) {
        Map<String, Object> tags = readTags(asset);
        tags.put(key, value);
        writeTags(asset, tags);
    }

    private Map<String, Object> readTags(CloudAssetEntity asset) {
        Map<String, Object> tags = new LinkedHashMap<>();
        String existing = asset.getTagsJson() == null ? "" : asset.getTagsJson();
        try {
            if (existing.startsWith("{")) {
                JsonNode n = mapper.readTree(existing);
                n.fields().forEachRemaining(e -> tags.put(e.getKey(),
                        e.getValue().isValueNode() ? e.getValue().asText() : e.getValue().toString()));
            }
        } catch (Exception ignored) {
        }
        return tags;
    }

    private void writeTags(CloudAssetEntity asset, Map<String, Object> tags) {
        try {
            asset.setTagsJson(mapper.writeValueAsString(tags));
        } catch (Exception e) {
            asset.setTagsJson("{\"imageAgentless\":true}");
        }
        asset.setLastSeenAt(Instant.now());
        assetRepository.save(asset);
    }

    private void persistImageVuln(CloudAssetEntity img, String cve, String severity,
                                  String product, boolean kev) {
        String dig = digestOf(img);
        if (dig.isBlank()) dig = img.getExternalId();
        upsertHostVuln(img.getProvider(), dig, img.getId().toString(), cve, severity, product, kev);
        if (img.getName() != null && !img.getName().equalsIgnoreCase(dig)) {
            upsertHostVuln(img.getProvider(), img.getName(), img.getId().toString(), cve, severity, product, kev);
        }
    }

    private void upsertHostVuln(String provider, String hostname, String deviceId, String cve,
                                String severity, String product, boolean exploited) {
        if (hostname == null || hostname.isBlank() || cve == null || cve.isBlank()) return;
        String p = provider == null ? "aws" : provider;
        HostVulnEntity hv = hostVulnRepository.findByProviderAndHostnameAndCveId(p, hostname, cve)
                .orElseGet(HostVulnEntity::new);
        if (hv.getId() == null) hv.setId(UUID.randomUUID());
        hv.setProvider(p);
        hv.setHostname(hostname);
        hv.setDeviceId(deviceId);
        hv.setCveId(cve);
        hv.setSeverity(severity);
        hv.setProduct(product == null ? "image" : product);
        hv.setExploited(exploited);
        hostVulnRepository.save(hv);
    }

    private boolean link(UUID from, UUID to, String relation) {
        if (from == null || to == null || from.equals(to)) return false;
        if (edgeRepository.existsByFromAssetIdAndToAssetIdAndRelation(from, to, relation)) return false;
        CloudAssetEdgeEntity edge = new CloudAssetEdgeEntity();
        edge.setId(UUID.randomUUID());
        edge.setFromAssetId(from);
        edge.setToAssetId(to);
        edge.setRelation(relation);
        edgeRepository.save(edge);
        return true;
    }

    private void linkContains(UUID repoId) {
        // best-effort: attach registry under first aws account node
        for (CloudAssetEntity a : TenantAssets.list(assetRepository)) {
            if ("aws".equalsIgnoreCase(a.getProvider())
                    && ("account".equalsIgnoreCase(a.getAssetType()) || "aws-account".equalsIgnoreCase(a.getAssetType()))) {
                link(a.getId(), repoId, "contains");
                return;
            }
        }
    }

    private String meta(String kind, String repo, String uri, String digest, List<String> tags, JsonNode raw) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kind", kind);
        m.put("repository", repo);
        m.put("uri", uri);
        if (digest != null) m.put("imageDigest", digest);
        if (tags != null) m.put("tags", tags);
        m.put("raw", raw);
        try {
            return mapper.writeValueAsString(m);
        } catch (Exception e) {
            return "{\"imageDigest\":\"" + (digest == null ? "" : digest) + "\"}";
        }
    }

    private JsonNode awsJson(String region, String profile, List<String> sub) {
        List<String> cmd = new ArrayList<>();
        cmd.add("aws");
        cmd.addAll(sub);
        cmd.add("--region");
        cmd.add(region);
        cmd.add("--output");
        cmd.add("json");
        if (profile != null && !profile.isBlank()) {
            cmd.add("--profile");
            cmd.add(profile);
        }
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 90);
        if (!out.success() || out.stdout() == null || out.stdout().isBlank()) return null;
        try {
            return mapper.readTree(out.stdout());
        } catch (Exception e) {
            return null;
        }
    }

    private JsonNode azJson(List<String> sub) {
        List<String> cmd = new ArrayList<>();
        cmd.add("az");
        cmd.addAll(sub);
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 90);
        if (!out.success() || out.stdout() == null || out.stdout().isBlank()) return null;
        try {
            return mapper.readTree(out.stdout());
        } catch (Exception e) {
            return null;
        }
    }

    private JsonNode gcloudJson(List<String> cmd) {
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 90);
        if (!out.success() || out.stdout() == null || out.stdout().isBlank()) return null;
        try {
            return mapper.readTree(out.stdout());
        } catch (Exception e) {
            return null;
        }
    }

    private static String regionOrProject(String target) {
        if (target.contains(":")) return target.substring(target.indexOf(':') + 1);
        return target.startsWith("gcp") ? "" : "us-east-1";
    }

    private static String accountFromArn(String arn) {
        String[] p = arn.split(":");
        return p.length > 4 ? p[4] : "";
    }

    private static String guessProvider(String blob) {
        String b = blob.toLowerCase(Locale.ROOT);
        if (b.contains("azurecr.io")) return "azure";
        if (b.contains("pkg.dev") || b.contains("gcr.io")) return "gcp";
        return "aws";
    }

    private static String sourceOf(FindingEntity f) {
        String eng = f.getEngineUsed() == null ? "" : f.getEngineUsed().toLowerCase(Locale.ROOT);
        if (eng.contains("trivy")) return "trivy";
        if (eng.contains("inspector")) return "inspector-ecr";
        if (eng.contains("grype")) return "grype";
        if (eng.contains("osv")) return "sbom-osv";
        return "finding";
    }

    private String appendBaseImageHint(String baseRemediation, String imageName) {
        String rem = baseRemediation == null ? "" : baseRemediation;
        try {
            String hint = chainguardCatalogSync.suggestRemediationHint(imageName);
            if (hint == null || hint.isBlank()) {
                // common language/runtime cues from image name
                String lower = imageName == null ? "" : imageName.toLowerCase(Locale.ROOT);
                if (lower.contains("java") || lower.contains("jdk") || lower.contains("jre")
                        || lower.contains("temurin") || lower.contains("openjdk")) {
                    hint = chainguardCatalogSync.suggestRemediationHint("openjdk");
                } else if (lower.contains("node")) {
                    hint = chainguardCatalogSync.suggestRemediationHint("node");
                } else if (lower.contains("python")) {
                    hint = chainguardCatalogSync.suggestRemediationHint("python");
                } else if (lower.contains("alpine") || lower.contains("ubuntu") || lower.contains("debian")) {
                    hint = chainguardCatalogSync.suggestRemediationHint("alpine");
                }
            }
            if (hint != null && !hint.isBlank()) {
                return rem + (rem.isBlank() ? "" : " ") + hint;
            }
        } catch (Exception ignored) {
        }
        return rem;
    }

    private static String shortDig(String dig) {
        if (dig == null) return "";
        return dig.length() <= 19 ? dig : dig.substring(0, 19) + "…";
    }

    private static int intTag(Object v) {
        if (v == null) return 0;
        try {
            return Integer.parseInt(String.valueOf(v).replaceAll("[^0-9]", ""));
        } catch (Exception e) {
            return 0;
        }
    }

    private FindingDraft info(String title, String desc) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setSubCategory("IMAGE_AGENTLESS")
                .setComplianceTags("CNAPP|IMAGE_AGENTLESS|PHASE_B")
                .setEngineUsed("builtin-image-agentless@0.1")
                .setRawTool("builtin-image-agentless")
                .setFingerprint("image-agentless|info|" + title);
    }

    private static final class SyncStats {
        int registryImages;
        int workloadsBound;
        int sbomLinks;
        int cveJoins;
        int kev;
        int fanOut;
        int edges;
    }
}
