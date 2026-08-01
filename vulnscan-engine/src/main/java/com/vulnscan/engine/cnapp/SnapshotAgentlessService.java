package com.vulnscan.engine.cnapp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.HostVulnEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.tenant.TenantAssets;
import com.vulnscan.engine.correlate.ThreatIntelService;
import com.vulnscan.engine.external.ProcessRunner;
import com.vulnscan.engine.external.TrivyFsRunner;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Phase C snapshot / disk agentless engine (self-hosted control plane).
 * <p>
 * Default mode is <b>read-only</b>: inventory EBS/Azure disks/GCP PDs + snapshots,
 * bind volumes→compute ({@code attached-to}) and snapshots→volumes ({@code snapshot-of}),
 * stamp posture, feed HostVuln / attack paths.
 * <p>
 * Optional filesystem CVE scan only when {@code scanFilesystem=true} and a validated
 * absolute {@code mountPath} is supplied (operator-mounted read-only root). Never creates,
 * copies, attaches, or deletes cloud snapshots.
 */
@Service
public class SnapshotAgentlessService {

    private final ProcessRunner processRunner;
    private final TrivyFsRunner trivyFsRunner;
    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final HostVulnRepository hostVulnRepository;
    private final ThreatIntelService threatIntel;
    private final ObjectMapper mapper = new ObjectMapper();

    public SnapshotAgentlessService(ProcessRunner processRunner,
                                    TrivyFsRunner trivyFsRunner,
                                    CloudAssetRepository assetRepository,
                                    CloudAssetEdgeRepository edgeRepository,
                                    HostVulnRepository hostVulnRepository,
                                    ThreatIntelService threatIntel) {
        this.processRunner = processRunner;
        this.trivyFsRunner = trivyFsRunner;
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.hostVulnRepository = hostVulnRepository;
        this.threatIntel = threatIntel;
    }

    @Transactional
    public List<FindingDraft> scan(String target, String profile, Map<String, String> options) {
        String lower = target == null ? "aws" : target.toLowerCase(Locale.ROOT).trim();
        Map<String, String> opts = options == null ? Map.of() : options;
        List<FindingDraft> out = new ArrayList<>();
        SyncStats stats = new SyncStats();

        if (lower.startsWith("azure")) {
            out.addAll(discoverAzure(stats));
        } else if (lower.startsWith("gcp")) {
            out.addAll(discoverGcp(regionOrProject(lower), stats));
        } else {
            out.addAll(discoverAws(regionOrProject(lower), profile, stats));
        }

        out.addAll(bindFromComputeMetadata(stats));
        out.addAll(postureFindings(stats));
        out.addAll(optionalFilesystemScan(opts, stats));
        out.addAll(fanOutPublicCompute(stats));

        out.add(new FindingDraft()
                .setTitle("Snapshot agentless sync summary")
                .setDescription("volumes=" + stats.volumes
                        + " snapshots=" + stats.snapshots
                        + " attached=" + stats.attached
                        + " snapshotEdges=" + stats.snapshotEdges
                        + " unencrypted=" + stats.unencrypted
                        + " publicCompute=" + stats.publicAttached
                        + " fsCves=" + stats.fsCves
                        + " kev=" + stats.kev
                        + " mode=read-only"
                        + (stats.fsScanned ? "+fs" : ""))
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setSubCategory("SNAPSHOT_AGENTLESS_SUMMARY")
                .setComplianceTags("CNAPP|SNAPSHOT_AGENTLESS|PHASE_C|READ_ONLY")
                .setEngineUsed("builtin-snapshot-agentless@0.1")
                .setRawTool("builtin-snapshot-agentless")
                .setFingerprint("snapshot-agentless|summary|" + lower + "|" + stats.volumes
                        + "|" + stats.snapshots + "|" + stats.fsCves));
        return out;
    }

    /**
     * Discover operator-mounted snapshot roots under a base directory (default {@code /mnt}).
     * Looks for directories named {@code vulnscan-snap*} — never creates cloud snapshots.
     */
    public Map<String, Object> discoverLocalMounts(String baseDir) {
        String base = baseDir == null || baseDir.isBlank() ? "/mnt" : baseDir.trim();
        List<Map<String, Object>> mounts = new ArrayList<>();
        Path root;
        try {
            root = Path.of(base).toAbsolutePath().normalize();
        } catch (Exception e) {
            return Map.of("base", base, "mounts", List.of(), "error", "invalid base path");
        }
        if (!Files.isDirectory(root)) {
            Map<String, Object> miss = new LinkedHashMap<>();
            miss.put("base", root.toString());
            miss.put("mounts", List.of());
            miss.put("message", "Base directory missing — create e.g. /mnt/vulnscan-snap-vol-xxx and mount RO snapshot there");
            return miss;
        }
        try (var stream = Files.list(root)) {
            stream.filter(Files::isDirectory)
                    .filter(p -> {
                        String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
                        return n.startsWith("vulnscan-snap") || n.startsWith("vulnscan_snap");
                    })
                    .sorted()
                    .limit(40)
                    .forEach(p -> {
                        Map<String, Object> row = new LinkedHashMap<>();
                        row.put("mountPath", p.toAbsolutePath().normalize().toString());
                        row.put("name", p.getFileName().toString());
                        try {
                            row.put("readable", Files.isReadable(p));
                        } catch (Exception ex) {
                            row.put("readable", false);
                        }
                        mounts.add(row);
                    });
        } catch (Exception e) {
            Map<String, Object> err = new LinkedHashMap<>();
            err.put("base", root.toString());
            err.put("mounts", mounts);
            err.put("error", e.getMessage());
            return err;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("base", root.toString());
        out.put("mounts", mounts);
        out.put("count", mounts.size());
        out.put("cue", "Operator mounts RO snapshot roots; POST /cnapp/snapshot-agentless/scan-fs to Trivy-scan");
        return out;
    }

    /**
     * Scan a single operator-mounted filesystem root with Trivy and optionally bind CVEs to inventory.
     */
    @Transactional
    public Map<String, Object> scanMountedFilesystem(String mountPath, String bindAsset, UUID tenantId) {
        return TenantScope.call(tenantId, () -> {
            SyncStats stats = new SyncStats();
            Map<String, String> opts = new LinkedHashMap<>();
            opts.put("scanFilesystem", "true");
            opts.put("mountPath", mountPath == null ? "" : mountPath);
            if (bindAsset != null && !bindAsset.isBlank()) opts.put("bindAsset", bindAsset.trim());
            List<FindingDraft> findings = optionalFilesystemScan(opts, stats);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("fsScanned", stats.fsScanned);
            out.put("fsCves", stats.fsCves);
            out.put("kev", stats.kev);
            out.put("mountPath", mountPath);
            out.put("bindAsset", bindAsset);
            out.put("findingCount", findings.size());
            out.put("findings", findings.stream().limit(40).map(d -> {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("title", d.getTitle());
                row.put("severity", d.getSeverity() == null ? null : d.getSeverity().name());
                row.put("cveId", d.getCveId());
                row.put("subCategory", d.getSubCategory());
                row.put("location", d.getLocation());
                return row;
            }).toList());
            out.put("tenantId", tenantId == null ? null : tenantId.toString());
            out.put("mode", "read-only-fs-worker");
            return out;
        });
    }

    public Map<String, Object> summary() {
        return summary(null);
    }

    public Map<String, Object> summary(UUID tenantId) {
        List<CloudAssetEntity> assets = TenantAssets.list(assetRepository, tenantId);
        java.util.Set<UUID> ids = new LinkedHashSet<>();
        for (CloudAssetEntity a : assets) ids.add(a.getId());
        List<CloudAssetEdgeEntity> edges = edgeRepository.findAll().stream()
                .filter(e -> ids.contains(e.getFromAssetId()) && ids.contains(e.getToAssetId()))
                .toList();
        int volumes = 0;
        int snapshots = 0;
        int stamped = 0;
        int unencrypted = 0;
        int publicAttached = 0;
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        for (CloudAssetEntity a : assets) {
            byId.put(a.getId(), a);
            String type = typeOf(a);
            if (isVolumeType(type)) {
                volumes++;
                String tags = a.getTagsJson() == null ? "" : a.getTagsJson();
                if (tags.contains("snapshotAgentless") || tags.contains("\"unencryptedDisk\"")) stamped++;
                if (tags.contains("\"unencryptedDisk\":true") || tags.contains("\"encrypted\":\"false\"")
                        || metaUnencrypted(a)) {
                    unencrypted++;
                }
            }
            if (isSnapshotType(type)) snapshots++;
        }
        int attached = 0;
        int snapEdges = 0;
        for (CloudAssetEdgeEntity e : edges) {
            if ("attached-to".equals(e.getRelation())) {
                attached++;
                CloudAssetEntity compute = byId.get(e.getToAssetId());
                if (compute != null && compute.isPublicExposure()) publicAttached++;
            }
            if ("snapshot-of".equals(e.getRelation())) snapEdges++;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("volumes", volumes);
        m.put("snapshots", snapshots);
        m.put("attachedEdges", attached);
        m.put("snapshotOfEdges", snapEdges);
        m.put("unencryptedVolumes", unencrypted);
        m.put("publicComputeWithDisk", publicAttached);
        m.put("snapshotAgentlessStamped", stamped);
        m.put("mode", "read-only");
        m.put("engines", List.of("ebs", "azure-disk", "gcp-pd", "trivy-fs-optional"));
        m.put("createSnapshots", false);
        m.put("tenantId", tenantId == null ? null : tenantId.toString());
        return m;
    }

    public Map<String, Object> diskDetail(String idOrExternal) {
        return diskDetail(idOrExternal, null);
    }

    public Map<String, Object> diskDetail(String idOrExternal, UUID tenantId) {
        Map<String, Object> m = new LinkedHashMap<>();
        CloudAssetEntity disk = resolveAsset(idOrExternal, tenantId);
        if (disk == null || !TenantScope.visible(disk.getTenantId(), tenantId)) {
            m.put("found", false);
            return m;
        }
        m.put("found", true);
        m.put("assetId", disk.getId().toString());
        m.put("type", disk.getAssetType());
        m.put("name", disk.getName());
        m.put("externalId", disk.getExternalId());
        m.put("provider", disk.getProvider());
        m.put("region", disk.getRegion());
        m.put("tags", disk.getTagsJson());
        m.put("metadata", disk.getMetadataJson());

        List<Map<String, Object>> attached = new ArrayList<>();
        List<Map<String, Object>> snaps = new ArrayList<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if ("attached-to".equals(e.getRelation()) && disk.getId().equals(e.getFromAssetId())) {
                assetRepository.findById(e.getToAssetId()).ifPresent(c -> attached.add(assetRow(c)));
            }
            if ("snapshot-of".equals(e.getRelation()) && disk.getId().equals(e.getToAssetId())) {
                assetRepository.findById(e.getFromAssetId()).ifPresent(s -> snaps.add(assetRow(s)));
            }
            if ("snapshot-of".equals(e.getRelation()) && disk.getId().equals(e.getFromAssetId())) {
                assetRepository.findById(e.getToAssetId()).ifPresent(v -> {
                    Map<String, Object> row = assetRow(v);
                    row.put("relation", "source-volume");
                    snaps.add(row);
                });
            }
        }
        m.put("attachedCompute", attached);
        m.put("relatedSnapshotsOrVolumes", snaps);

        List<Map<String, Object>> cves = new ArrayList<>();
        for (String host : List.of(nullToEmpty(disk.getExternalId()), nullToEmpty(disk.getName()))) {
            if (host.isBlank()) continue;
            for (HostVulnEntity hv : hostVulnRepository.findByHostnameIgnoreCase(host)) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("cve", hv.getCveId());
                row.put("severity", hv.getSeverity());
                row.put("product", hv.getProduct());
                row.put("kev", hv.isExploited());
                cves.add(row);
            }
        }
        m.put("cves", cves.stream().limit(80).toList());
        return m;
    }

    // ── discovery ────────────────────────────────────────────────────────────

    private List<FindingDraft> discoverAws(String region, String profile, SyncStats stats) {
        List<FindingDraft> out = new ArrayList<>();
        if (!processRunner.commandExists("aws")) {
            out.add(info("AWS CLI missing — snapshot/disk discovery skipped", "Install awscli"));
            return out;
        }
        Map<String, UUID> instanceIds = indexByExternal("aws", "ec2");
        JsonNode vols = awsJson(region, profile, List.of("ec2", "describe-volumes", "--max-results", "100"));
        if (vols != null) {
            int n = 0;
            for (JsonNode v : vols.path("Volumes")) {
                if (n++ >= 80) break;
                String volId = v.path("VolumeId").asText("");
                if (volId.isBlank()) continue;
                boolean encrypted = v.path("Encrypted").asBoolean(false);
                String state = v.path("State").asText("");
                List<String> attachments = new ArrayList<>();
                for (JsonNode a : v.path("Attachments")) {
                    String iid = a.path("InstanceId").asText("");
                    if (!iid.isBlank()) attachments.add(iid);
                }
                Map<String, Object> meta = new LinkedHashMap<>();
                meta.put("kind", "ebs-volume");
                meta.put("encrypted", encrypted);
                meta.put("state", state);
                meta.put("sizeGiB", v.path("Size").asInt(0));
                meta.put("volumeType", v.path("VolumeType").asText(""));
                meta.put("snapshotId", v.path("SnapshotId").asText(""));
                meta.put("attachments", attachments);
                meta.put("raw", v);
                UUID volUuid = upsert("aws", "ebs-volume", volId, volId, region, accountHint(v), false, meta);
                stampDisk(volUuid, "ebs", encrypted, attachments.size());
                stats.volumes++;
                for (String iid : attachments) {
                    UUID ec2 = instanceIds.get(iid);
                    if (ec2 == null) {
                        ec2 = upsert("aws", "ec2", iid, iid, region, "", false,
                                Map.of("kind", "ec2-stub", "fromVolume", volId));
                        instanceIds.put(iid, ec2);
                    }
                    if (link(volUuid, ec2, "attached-to")) {
                        stats.attached++;
                        assetRepository.findById(ec2).ifPresent(c -> {
                            if (c.isPublicExposure()) stats.publicAttached++;
                            mergeTag(c, "hasAttachedDisk", true);
                            mergeTag(c, "snapshotAgentless", true);
                        });
                    }
                }
                if (!encrypted) {
                    stats.unencrypted++;
                    out.add(new FindingDraft()
                            .setTitle("Unencrypted EBS volume: " + volId)
                            .setDescription("Volume is not encrypted at rest; attached to "
                                    + attachments + ". Enable EBS encryption by default.")
                            .setSeverity(attachments.isEmpty() ? Severity.MEDIUM : Severity.HIGH)
                            .setCategory(FindingCategory.MISCONFIG)
                            .setSubCategory("SNAPSHOT_AGENTLESS_UNENCRYPTED")
                            .setLocation(volId)
                            .setComplianceTags("CNAPP|SNAPSHOT_AGENTLESS|ENCRYPTION|CIS")
                            .setRemediation("Create encrypted snapshot, restore volume with encryption, remount.")
                            .setEngineUsed("builtin-snapshot-agentless@0.1")
                            .setRawTool("builtin-snapshot-agentless")
                            .setFingerprint("snapshot-agentless|unenc|aws|" + volId));
                }
            }
        } else {
            out.add(info("EBS volumes unavailable", "Grant ec2:DescribeVolumes"));
        }

        JsonNode snaps = awsJson(region, profile, List.of(
                "ec2", "describe-snapshots", "--owner-ids", "self", "--max-results", "100"));
        if (snaps != null) {
            int n = 0;
            for (JsonNode s : snaps.path("Snapshots")) {
                if (n++ >= 80) break;
                String snapId = s.path("SnapshotId").asText("");
                if (snapId.isBlank()) continue;
                boolean encrypted = s.path("Encrypted").asBoolean(false);
                String srcVol = s.path("VolumeId").asText("");
                Map<String, Object> meta = new LinkedHashMap<>();
                meta.put("kind", "ebs-snapshot");
                meta.put("encrypted", encrypted);
                meta.put("volumeId", srcVol);
                meta.put("state", s.path("State").asText(""));
                meta.put("startTime", s.path("StartTime").asText(""));
                meta.put("raw", s);
                UUID snapUuid = upsert("aws", "ebs-snapshot", snapId,
                        s.path("Description").asText(snapId), region, "", false, meta);
                stampSnapshot(snapUuid, "ebs", encrypted, srcVol);
                stats.snapshots++;
                if (!srcVol.isBlank()) {
                    UUID vol = TenantAssets.find(assetRepository, "aws", srcVol)
                            .map(CloudAssetEntity::getId)
                            .orElseGet(() -> upsert("aws", "ebs-volume", srcVol, srcVol, region, "", false,
                                    Map.of("kind", "ebs-volume-stub", "fromSnapshot", snapId)));
                    if (link(snapUuid, vol, "snapshot-of")) stats.snapshotEdges++;
                }
                if (!encrypted) {
                    out.add(new FindingDraft()
                            .setTitle("Unencrypted EBS snapshot: " + snapId)
                            .setDescription("Snapshot of " + srcVol + " is not encrypted.")
                            .setSeverity(Severity.HIGH)
                            .setCategory(FindingCategory.MISCONFIG)
                            .setSubCategory("SNAPSHOT_AGENTLESS_UNENCRYPTED")
                            .setLocation(snapId)
                            .setComplianceTags("CNAPP|SNAPSHOT_AGENTLESS|ENCRYPTION")
                            .setRemediation("Copy snapshot with encryption enabled; retire plaintext copy.")
                            .setEngineUsed("builtin-snapshot-agentless@0.1")
                            .setRawTool("builtin-snapshot-agentless")
                            .setFingerprint("snapshot-agentless|unenc-snap|aws|" + snapId));
                }
            }
        }
        out.add(info("AWS disk/snapshot inventory: volumes=" + stats.volumes + " snapshots=" + stats.snapshots,
                "Read-only describe-volumes / describe-snapshots; no snapshot create."));
        return out;
    }

    private List<FindingDraft> discoverAzure(SyncStats stats) {
        List<FindingDraft> out = new ArrayList<>();
        if (!processRunner.commandExists("az")) {
            out.add(info("Azure CLI missing — disk/snapshot discovery skipped", "Install az cli"));
            return out;
        }
        Map<String, UUID> vms = indexByExternal("azure", "vm");
        JsonNode disks = azJson(List.of("disk", "list", "-o", "json"));
        if (disks != null && disks.isArray()) {
            int n = 0;
            for (JsonNode d : disks) {
                if (n++ >= 80) break;
                String id = d.path("id").asText(d.path("name").asText(""));
                String name = d.path("name").asText(id);
                if (id.isBlank()) continue;
                boolean encrypted = isAzureDiskEncrypted(d);
                String managedBy = d.path("managedBy").asText("");
                Map<String, Object> meta = new LinkedHashMap<>();
                meta.put("kind", "managed-disk");
                meta.put("encrypted", encrypted);
                meta.put("managedBy", managedBy);
                meta.put("diskSizeGb", d.path("diskSizeGb").asInt(0));
                meta.put("raw", d);
                UUID diskId = upsert("azure", "managed-disk", id, name,
                        d.path("location").asText(""), "", false, meta);
                stampDisk(diskId, "azure-disk", encrypted, managedBy.isBlank() ? 0 : 1);
                stats.volumes++;
                if (!managedBy.isBlank()) {
                    UUID vm = vms.get(managedBy.toLowerCase(Locale.ROOT));
                    if (vm == null) {
                        // match by suffix name
                        for (Map.Entry<String, UUID> e : vms.entrySet()) {
                            if (e.getKey().endsWith("/" + managedBy.substring(managedBy.lastIndexOf('/') + 1)
                                    .toLowerCase(Locale.ROOT))
                                    || managedBy.toLowerCase(Locale.ROOT).endsWith(e.getKey())) {
                                vm = e.getValue();
                                break;
                            }
                        }
                    }
                    if (vm == null) {
                        vm = upsert("azure", "vm", managedBy,
                                managedBy.substring(managedBy.lastIndexOf('/') + 1),
                                d.path("location").asText(""), "", false,
                                Map.of("kind", "vm-stub", "fromDisk", id));
                    }
                    if (link(diskId, vm, "attached-to")) {
                        stats.attached++;
                        UUID finalVm = vm;
                        assetRepository.findById(finalVm).ifPresent(c -> {
                            if (c.isPublicExposure()) stats.publicAttached++;
                            mergeTag(c, "hasAttachedDisk", true);
                            mergeTag(c, "snapshotAgentless", true);
                        });
                    }
                }
                if (!encrypted) {
                    stats.unencrypted++;
                    out.add(diskUnencFinding("azure", id, "Enable Azure Disk Encryption / encryption at rest."));
                }
            }
        }
        JsonNode snaps = azJson(List.of("snapshot", "list", "-o", "json"));
        if (snaps != null && snaps.isArray()) {
            int n = 0;
            for (JsonNode s : snaps) {
                if (n++ >= 80) break;
                String id = s.path("id").asText(s.path("name").asText(""));
                String name = s.path("name").asText(id);
                if (id.isBlank()) continue;
                boolean encrypted = isAzureDiskEncrypted(s);
                String src = s.path("creationData").path("sourceResourceId").asText("");
                Map<String, Object> meta = new LinkedHashMap<>();
                meta.put("kind", "azure-snapshot");
                meta.put("encrypted", encrypted);
                meta.put("sourceResourceId", src);
                meta.put("raw", s);
                UUID snapId = upsert("azure", "azure-snapshot", id, name,
                        s.path("location").asText(""), "", false, meta);
                stampSnapshot(snapId, "azure-snapshot", encrypted, src);
                stats.snapshots++;
                if (!src.isBlank()) {
                    UUID vol = TenantAssets.find(assetRepository, "azure", src)
                            .map(CloudAssetEntity::getId)
                            .orElseGet(() -> upsert("azure", "managed-disk", src,
                                    src.substring(src.lastIndexOf('/') + 1),
                                    s.path("location").asText(""), "", false,
                                    Map.of("kind", "disk-stub", "fromSnapshot", id)));
                    if (link(snapId, vol, "snapshot-of")) stats.snapshotEdges++;
                }
            }
        }
        out.add(info("Azure disk/snapshot inventory: volumes=" + stats.volumes + " snapshots=" + stats.snapshots,
                "Read-only az disk/snapshot list; no snapshot create."));
        return out;
    }

    private List<FindingDraft> discoverGcp(String project, SyncStats stats) {
        List<FindingDraft> out = new ArrayList<>();
        if (!processRunner.commandExists("gcloud")) {
            out.add(info("gcloud missing — PD/snapshot discovery skipped", "Install gcloud SDK"));
            return out;
        }
        Map<String, UUID> gce = indexByExternal("gcp", "gce");
        List<String> diskCmd = gcloudBase(project, "compute", "disks", "list");
        JsonNode disks = gcloudJson(diskCmd);
        if (disks != null && disks.isArray()) {
            int n = 0;
            for (JsonNode d : disks) {
                if (n++ >= 80) break;
                String name = d.path("name").asText("");
                String self = d.path("selfLink").asText(name);
                if (name.isBlank()) continue;
                // GCP encrypts PDs by default (Google-managed or CMEK)
                boolean encrypted = true;
                List<String> users = new ArrayList<>();
                for (JsonNode u : d.path("users")) users.add(u.asText());
                Map<String, Object> meta = new LinkedHashMap<>();
                meta.put("kind", "persistent-disk");
                meta.put("encrypted", encrypted);
                meta.put("users", users);
                meta.put("sizeGb", d.path("sizeGb").asText(""));
                meta.put("raw", d);
                String zone = d.path("zone").asText("");
                if (zone.contains("/")) zone = zone.substring(zone.lastIndexOf('/') + 1);
                UUID diskId = upsert("gcp", "persistent-disk", self, name, zone, project, false, meta);
                stampDisk(diskId, "gcp-pd", encrypted, users.size());
                stats.volumes++;
                for (String user : users) {
                    UUID inst = gce.get(user.toLowerCase(Locale.ROOT));
                    if (inst == null) {
                        for (Map.Entry<String, UUID> e : gce.entrySet()) {
                            if (user.toLowerCase(Locale.ROOT).endsWith("/" + e.getKey())
                                    || e.getKey().endsWith(user.toLowerCase(Locale.ROOT))) {
                                inst = e.getValue();
                                break;
                            }
                        }
                    }
                    if (inst == null) {
                        String iname = user.contains("/") ? user.substring(user.lastIndexOf('/') + 1) : user;
                        inst = upsert("gcp", "gce", user, iname, zone, project, false,
                                Map.of("kind", "gce-stub", "fromDisk", self));
                    }
                    if (link(diskId, inst, "attached-to")) {
                        stats.attached++;
                        UUID finalInst = inst;
                        assetRepository.findById(finalInst).ifPresent(c -> {
                            if (c.isPublicExposure()) stats.publicAttached++;
                            mergeTag(c, "hasAttachedDisk", true);
                            mergeTag(c, "snapshotAgentless", true);
                        });
                    }
                }
            }
        }
        List<String> snapCmd = gcloudBase(project, "compute", "snapshots", "list");
        JsonNode snaps = gcloudJson(snapCmd);
        if (snaps != null && snaps.isArray()) {
            int n = 0;
            for (JsonNode s : snaps) {
                if (n++ >= 80) break;
                String name = s.path("name").asText("");
                String self = s.path("selfLink").asText(name);
                if (name.isBlank()) continue;
                String src = s.path("sourceDisk").asText("");
                Map<String, Object> meta = new LinkedHashMap<>();
                meta.put("kind", "gcp-snapshot");
                meta.put("encrypted", true);
                meta.put("sourceDisk", src);
                meta.put("raw", s);
                UUID snapId = upsert("gcp", "gcp-snapshot", self, name, "global", project, false, meta);
                stampSnapshot(snapId, "gcp-snapshot", true, src);
                stats.snapshots++;
                if (!src.isBlank()) {
                    UUID vol = TenantAssets.find(assetRepository, "gcp", src)
                            .map(CloudAssetEntity::getId)
                            .orElseGet(() -> upsert("gcp", "persistent-disk", src,
                                    src.substring(src.lastIndexOf('/') + 1), "", project, false,
                                    Map.of("kind", "pd-stub", "fromSnapshot", self)));
                    if (link(snapId, vol, "snapshot-of")) stats.snapshotEdges++;
                }
            }
        }
        out.add(info("GCP PD/snapshot inventory: volumes=" + stats.volumes + " snapshots=" + stats.snapshots,
                "Read-only gcloud compute disks/snapshots list; no snapshot create."));
        return out;
    }

    /** Parse BlockDeviceMappings / storageProfile / disks from existing compute metadata. */
    private List<FindingDraft> bindFromComputeMetadata(SyncStats stats) {
        List<FindingDraft> out = new ArrayList<>();
        for (CloudAssetEntity a : TenantAssets.list(assetRepository)) {
            String type = typeOf(a);
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson();
            if (type.contains("ec2") && meta.contains("BlockDeviceMappings")) {
                try {
                    JsonNode root = mapper.readTree(meta);
                    JsonNode inst = root.path("instance");
                    JsonNode bdm = inst.isMissingNode() ? root.path("BlockDeviceMappings")
                            : inst.path("BlockDeviceMappings");
                    for (JsonNode m : bdm) {
                        String volId = m.path("Ebs").path("VolumeId").asText("");
                        if (volId.isBlank()) continue;
                        UUID vol = TenantAssets.find(assetRepository, "aws", volId)
                                .map(CloudAssetEntity::getId)
                                .orElseGet(() -> upsert("aws", "ebs-volume", volId, volId,
                                        a.getRegion(), a.getAccountId(), false,
                                        Map.of("kind", "ebs-from-instance", "instanceId", a.getExternalId())));
                        if (link(vol, a.getId(), "attached-to")) stats.attached++;
                    }
                } catch (Exception ignored) {
                }
            }
            if (type.equals("vm") && (meta.contains("osDisk") || meta.contains("storageProfile"))) {
                try {
                    JsonNode root = mapper.readTree(meta);
                    JsonNode os = root.path("storageProfile").path("osDisk");
                    if (os.isMissingNode()) os = root.path("osDisk");
                    String diskId = os.path("managedDisk").path("id").asText(os.path("id").asText(""));
                    if (!diskId.isBlank()) {
                        UUID vol = TenantAssets.find(assetRepository, "azure", diskId)
                                .map(CloudAssetEntity::getId)
                                .orElseGet(() -> upsert("azure", "managed-disk", diskId,
                                        diskId.substring(diskId.lastIndexOf('/') + 1),
                                        a.getRegion(), a.getAccountId(), false,
                                        Map.of("kind", "disk-from-vm", "vm", a.getExternalId())));
                        if (link(vol, a.getId(), "attached-to")) stats.attached++;
                    }
                } catch (Exception ignored) {
                }
            }
            if (type.equals("gce") && meta.contains("\"disks\"")) {
                try {
                    JsonNode root = mapper.readTree(meta);
                    JsonNode disks = root.path("disks");
                    if (!disks.isArray()) disks = root.path("raw").path("disks");
                    for (JsonNode d : disks) {
                        String src = d.path("source").asText("");
                        if (src.isBlank()) continue;
                        UUID vol = TenantAssets.find(assetRepository, "gcp", src)
                                .map(CloudAssetEntity::getId)
                                .orElseGet(() -> upsert("gcp", "persistent-disk", src,
                                        src.substring(src.lastIndexOf('/') + 1),
                                        a.getRegion(), a.getAccountId(), false,
                                        Map.of("kind", "pd-from-gce", "instance", a.getExternalId())));
                        if (link(vol, a.getId(), "attached-to")) stats.attached++;
                    }
                } catch (Exception ignored) {
                }
            }
        }
        out.add(info("Compute metadata disk bind complete",
                "attached-to edges reconciled from EC2/VM/GCE inventory metadata."));
        return out;
    }

    private List<FindingDraft> postureFindings(SyncStats stats) {
        List<FindingDraft> out = new ArrayList<>();
        // Public compute with attached unencrypted disk
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        for (CloudAssetEntity a : TenantAssets.list(assetRepository)) byId.put(a.getId(), a);
        Set<String> seen = new LinkedHashSet<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!"attached-to".equals(e.getRelation())) continue;
            CloudAssetEntity vol = byId.get(e.getFromAssetId());
            CloudAssetEntity compute = byId.get(e.getToAssetId());
            if (vol == null || compute == null || !compute.isPublicExposure()) continue;
            if (!metaUnencrypted(vol) && !(vol.getTagsJson() != null
                    && vol.getTagsJson().contains("\"unencryptedDisk\":true"))) {
                continue;
            }
            String fp = "snapshot-agentless|pub-unenc|" + compute.getExternalId() + "|" + vol.getExternalId();
            if (!seen.add(fp)) continue;
            out.add(new FindingDraft()
                    .setTitle("Public compute with unencrypted disk: " + compute.getName())
                    .setDescription(compute.getAssetType() + " is public and uses unencrypted volume "
                            + vol.getExternalId())
                    .setSeverity(Severity.CRITICAL)
                    .setCategory(FindingCategory.CORRELATION)
                    .setSubCategory("SNAPSHOT_AGENTLESS_PUBLIC_UNENCRYPTED")
                    .setLocation(compute.getExternalId() + "|" + vol.getExternalId())
                    .setComplianceTags("CNAPP|SNAPSHOT_AGENTLESS|PUBLIC|ENCRYPTION")
                    .setRemediation("Encrypt volume; restrict public exposure until remediated.")
                    .setEngineUsed("builtin-snapshot-agentless@0.1")
                    .setRawTool("builtin-snapshot-agentless")
                    .setFingerprint(fp));
            mergeTag(compute, "unencryptedDiskAttached", true);
            if (out.size() >= 30) break;
        }
        return out;
    }

    private List<FindingDraft> optionalFilesystemScan(Map<String, String> opts, SyncStats stats) {
        List<FindingDraft> out = new ArrayList<>();
        boolean scanFs = Boolean.parseBoolean(opts.getOrDefault("scanFilesystem", "false"));
        String mountPath = opts.getOrDefault("mountPath", "").trim();
        if (!scanFs) {
            out.add(info("Filesystem scan skipped (default)",
                    "Pass scanFilesystem=true and mountPath=/path/to/ro-mount to Trivy-scan an operator-mounted root. "
                            + "Cloud snapshot create/attach is never performed."));
            return out;
        }
        if (mountPath.isBlank()) {
            out.add(info("scanFilesystem=true but mountPath missing",
                    "Provide an absolute path to a read-only mounted snapshot root."));
            return out;
        }
        Path root;
        try {
            root = Path.of(mountPath).toAbsolutePath().normalize();
        } catch (Exception e) {
            out.add(info("Invalid mountPath", e.getMessage()));
            return out;
        }
        if (!root.isAbsolute() || !Files.isDirectory(root)) {
            out.add(info("mountPath must be an existing absolute directory", root.toString()));
            return out;
        }
        // Refuse obvious system roots
        String rp = root.toString();
        if (rp.equals("/") || rp.equals("/etc") || rp.equals("/usr") || rp.equals("/var")
                || rp.equals("/home") || rp.equals("/System") || rp.startsWith("/System/")) {
            out.add(info("Refusing to scan system root as snapshot mount",
                    "Use a dedicated snapshot mount point (e.g. /mnt/vulnscan-snap)."));
            return out;
        }
        if (!trivyFsRunner.available()) {
            out.add(info("Trivy not available — filesystem scan skipped", "Install trivy for snapshot fs CVEs"));
            return out;
        }
        stats.fsScanned = true;
        String bindAsset = opts.getOrDefault("bindAsset", "").trim();
        CloudAssetEntity target = bindAsset.isBlank() ? null : resolveAsset(bindAsset, TenantScope.current());
        List<FindingDraft> cves = trivyFsRunner.scan(root);
        int n = 0;
        for (FindingDraft d : cves) {
            if (n++ >= 100) break;
            if (d.getCveId() == null || d.getCveId().isBlank()) continue;
            boolean kev = threatIntel.isKev(d.getCveId());
            if (kev) {
                d.setKev(true);
                stats.kev++;
            }
            d.setEpss(threatIntel.epss(d.getCveId()));
            d.setSubCategory("SNAPSHOT_AGENTLESS_FS_CVE");
            d.setComplianceTags("CNAPP|SNAPSHOT_AGENTLESS|FS|PHASE_C"
                    + (kev ? "|KEV" : ""));
            d.setLocation((target != null ? target.getExternalId() + "|" : "") + root + "|"
                    + (d.getLocation() == null ? "" : d.getLocation()));
            d.setFingerprint("snapshot-agentless|fs|"
                    + (target == null ? root : target.getExternalId()) + "|" + d.getCveId()
                    + "|" + d.getPackageName());
            if (target != null) {
                persistVuln(target, d.getCveId(), d.getSeverity().name(),
                        d.getPackageName() == null ? "fs" : d.getPackageName(), kev);
                stampFs(target, d.getSeverity().name(), kev);
                // also stamp attached compute
                for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
                    if ("attached-to".equals(e.getRelation()) && target.getId().equals(e.getFromAssetId())) {
                        assetRepository.findById(e.getToAssetId()).ifPresent(c -> {
                            persistVuln(c, d.getCveId(), d.getSeverity().name(),
                                    d.getPackageName() == null ? "fs" : d.getPackageName(), kev);
                            mergeTag(c, "snapshotFsCve", true);
                            mergeTag(c, "lastSnapshotSeverity", d.getSeverity().name());
                        });
                    }
                }
            }
            stats.fsCves++;
            out.add(d);
        }
        out.add(info("Filesystem snapshot scan: " + stats.fsCves + " CVEs",
                "Trivy fs on " + root + (target == null ? "" : " bound to " + target.getExternalId())));
        return out;
    }

    private List<FindingDraft> fanOutPublicCompute(SyncStats stats) {
        List<FindingDraft> out = new ArrayList<>();
        for (CloudAssetEntity a : TenantAssets.list(assetRepository)) {
            if (!a.isPublicExposure()) continue;
            String tags = a.getTagsJson() == null ? "" : a.getTagsJson();
            if (!(tags.contains("snapshotFsCve") || tags.contains("unencryptedDiskAttached")
                    || tags.contains("\"lastSnapshotSeverity\":\"CRITICAL\"")
                    || tags.contains("\"lastSnapshotSeverity\":\"HIGH\""))) {
                continue;
            }
            out.add(new FindingDraft()
                    .setTitle("Public compute snapshot/disk risk: " + a.getName())
                    .setDescription("Public " + a.getAssetType()
                            + " has snapshot-agentless risk tags (unencrypted disk and/or fs CVEs).")
                    .setSeverity(Severity.CRITICAL)
                    .setCategory(FindingCategory.CORRELATION)
                    .setSubCategory("SNAPSHOT_AGENTLESS_FANOUT")
                    .setLocation(a.getExternalId())
                    .setComplianceTags("CNAPP|SNAPSHOT_AGENTLESS|FANOUT|PUBLIC")
                    .setRemediation("Encrypt disks, patch snapshot root, remove public exposure.")
                    .setEngineUsed("builtin-snapshot-agentless@0.1")
                    .setRawTool("builtin-snapshot-agentless")
                    .setFingerprint("snapshot-agentless|fanout|" + a.getId()));
            if (out.size() >= 25) break;
        }
        return out;
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    private Map<String, UUID> indexByExternal(String provider, String typeContains) {
        Map<String, UUID> m = new LinkedHashMap<>();
        for (CloudAssetEntity a : TenantAssets.list(assetRepository)) {
            if (!provider.equalsIgnoreCase(a.getProvider())) continue;
            String t = typeOf(a);
            if (!t.contains(typeContains) && !typeContains.equals(t)) continue;
            if (a.getExternalId() != null) {
                m.put(a.getExternalId().toLowerCase(Locale.ROOT), a.getId());
                m.put(a.getExternalId(), a.getId());
            }
            if (a.getName() != null) m.putIfAbsent(a.getName().toLowerCase(Locale.ROOT), a.getId());
        }
        return m;
    }

    private CloudAssetEntity resolveAsset(String idOrExternal, UUID tenantId) {
        if (idOrExternal == null || idOrExternal.isBlank()) return null;
        try {
            CloudAssetEntity byId = assetRepository.findById(UUID.fromString(idOrExternal)).orElse(null);
            if (byId != null && TenantScope.visible(byId.getTenantId(), tenantId)) return byId;
            if (byId != null) return null;
        } catch (Exception ignored) {
        }
        for (CloudAssetEntity a : TenantAssets.list(assetRepository, tenantId)) {
            if (idOrExternal.equalsIgnoreCase(a.getExternalId())
                    || idOrExternal.equalsIgnoreCase(a.getName())) {
                return a;
            }
        }
        return null;
    }

    private UUID upsert(String provider, String type, String externalId, String name,
                        String region, String account, boolean pub, Map<String, Object> meta) {
        String metaJson;
        try {
            metaJson = mapper.writeValueAsString(meta);
        } catch (Exception e) {
            metaJson = "{}";
        }
        CloudAssetEntity e = TenantAssets.find(assetRepository, provider, externalId)
                .orElseGet(CloudAssetEntity::new);
        if (e.getId() == null) e.setId(UUID.randomUUID());
        e.setTenantId(TenantScope.writeKey());
        e.setProvider(provider);
        e.setAssetType(type);
        e.setExternalId(externalId);
        e.setName(name == null || name.isBlank() ? externalId : name);
        e.setRegion(region == null ? "" : region);
        e.setAccountId(account == null ? "" : account);
        e.setPublicExposure(pub);
        e.setMetadataJson(metaJson.substring(0, Math.min(metaJson.length(), 8000)));
        e.setLastSeenAt(Instant.now());
        return assetRepository.save(e).getId();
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

    private void stampDisk(UUID id, String source, boolean encrypted, int attachments) {
        assetRepository.findById(id).ifPresent(a -> {
            Map<String, Object> tags = readTags(a);
            tags.put("snapshotAgentless", true);
            tags.put("diskSource", source);
            tags.put("unencryptedDisk", !encrypted);
            tags.put("attachmentCount", attachments);
            tags.put("snapshotAgentlessBoundAt", Instant.now().toString());
            writeTags(a, tags);
        });
    }

    private void stampSnapshot(UUID id, String source, boolean encrypted, String srcVol) {
        assetRepository.findById(id).ifPresent(a -> {
            Map<String, Object> tags = readTags(a);
            tags.put("snapshotAgentless", true);
            tags.put("snapshotSource", source);
            tags.put("unencryptedSnapshot", !encrypted);
            if (srcVol != null && !srcVol.isBlank()) tags.put("sourceVolume", srcVol);
            tags.put("snapshotAgentlessBoundAt", Instant.now().toString());
            writeTags(a, tags);
        });
    }

    private void stampFs(CloudAssetEntity a, String severity, boolean kev) {
        Map<String, Object> tags = readTags(a);
        tags.put("snapshotAgentless", true);
        tags.put("snapshotFsScanned", true);
        int count = intTag(tags.get("snapshotCveCount")) + 1;
        tags.put("snapshotCveCount", count);
        if (kev) tags.put("snapshotKevCount", intTag(tags.get("snapshotKevCount")) + 1);
        tags.put("lastSnapshotSeverity", severity);
        writeTags(a, tags);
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
            asset.setTagsJson("{\"snapshotAgentless\":true}");
        }
        asset.setLastSeenAt(Instant.now());
        assetRepository.save(asset);
    }

    private void persistVuln(CloudAssetEntity asset, String cve, String severity,
                             String product, boolean kev) {
        String host = asset.getName() == null ? asset.getExternalId() : asset.getName();
        upsertHostVuln(asset.getProvider(), host, asset.getExternalId(), cve, severity, product, kev);
        if (asset.getExternalId() != null && !asset.getExternalId().equalsIgnoreCase(host)) {
            upsertHostVuln(asset.getProvider(), asset.getExternalId(), asset.getExternalId(),
                    cve, severity, product, kev);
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
        hv.setProduct(product == null ? "snapshot-fs" : product);
        hv.setExploited(exploited);
        hostVulnRepository.save(hv);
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

    private List<String> gcloudBase(String proj, String... parts) {
        List<String> cmd = new ArrayList<>();
        cmd.add("gcloud");
        cmd.addAll(List.of(parts));
        cmd.add("--format=json");
        if (proj != null && !proj.isBlank()) {
            cmd.add("--project");
            cmd.add(proj);
        }
        return cmd;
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

    private FindingDraft diskUnencFinding(String provider, String id, String rem) {
        return new FindingDraft()
                .setTitle("Unencrypted disk: " + id)
                .setDescription("Disk encryption at rest is not enabled (" + provider + ").")
                .setSeverity(Severity.HIGH)
                .setCategory(FindingCategory.MISCONFIG)
                .setSubCategory("SNAPSHOT_AGENTLESS_UNENCRYPTED")
                .setLocation(id)
                .setComplianceTags("CNAPP|SNAPSHOT_AGENTLESS|ENCRYPTION")
                .setRemediation(rem)
                .setEngineUsed("builtin-snapshot-agentless@0.1")
                .setRawTool("builtin-snapshot-agentless")
                .setFingerprint("snapshot-agentless|unenc|" + provider + "|" + id);
    }

    private FindingDraft info(String title, String desc) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setSubCategory("SNAPSHOT_AGENTLESS")
                .setComplianceTags("CNAPP|SNAPSHOT_AGENTLESS|PHASE_C")
                .setEngineUsed("builtin-snapshot-agentless@0.1")
                .setRawTool("builtin-snapshot-agentless")
                .setFingerprint("snapshot-agentless|info|" + title);
    }

    private static boolean isAzureDiskEncrypted(JsonNode d) {
        JsonNode enc = d.path("encryption");
        if (!enc.isMissingNode() && !enc.isNull()) {
            String type = enc.path("type").asText("");
            if (type.toLowerCase(Locale.ROOT).contains("encryptionatrestwithplatformkey")
                    || type.toLowerCase(Locale.ROOT).contains("customerkey")
                    || type.toLowerCase(Locale.ROOT).contains("encryption")) {
                return true;
            }
            if ("EncryptionAtRestWithPlatformKey".equalsIgnoreCase(type)) return true;
        }
        // Azure typically encrypts by default with platform key
        return !enc.isMissingNode() && !enc.isNull();
    }

    private static boolean metaUnencrypted(CloudAssetEntity a) {
        String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
        return meta.contains("\"encrypted\":false") || meta.contains("\"encrypted\" : false");
    }

    private static boolean isVolumeType(String type) {
        return type.contains("ebs-volume") || type.contains("managed-disk") || type.contains("persistent-disk");
    }

    private static boolean isSnapshotType(String type) {
        return type.contains("snapshot");
    }

    private static String typeOf(CloudAssetEntity a) {
        return a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
    }

    private static String regionOrProject(String target) {
        if (target.contains(":")) return target.substring(target.indexOf(':') + 1);
        return target.startsWith("gcp") ? "" : "us-east-1";
    }

    private static String accountHint(JsonNode v) {
        // not always present on volume
        return "";
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static int intTag(Object v) {
        if (v == null) return 0;
        try {
            return Integer.parseInt(String.valueOf(v).replaceAll("[^0-9]", ""));
        } catch (Exception e) {
            return 0;
        }
    }

    private static Map<String, Object> assetRow(CloudAssetEntity a) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", a.getId().toString());
        row.put("type", a.getAssetType());
        row.put("name", a.getName());
        row.put("externalId", a.getExternalId());
        row.put("public", a.isPublicExposure());
        row.put("provider", a.getProvider());
        return row;
    }

    private static final class SyncStats {
        int volumes;
        int snapshots;
        int attached;
        int snapshotEdges;
        int unencrypted;
        int publicAttached;
        int fsCves;
        int kev;
        boolean fsScanned;
    }
}
