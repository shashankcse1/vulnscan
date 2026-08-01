package com.vulnscan.engine.registry;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RegistryProjectEntity;
import com.vulnscan.core.entity.RegistryProjectImageEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.RegistryProjectImageRepository;
import com.vulnscan.core.repository.RegistryProjectRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.service.ScanService;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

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
 * Wave 31 — Harbor-lite registry projects: inventory + enqueue REGISTRY scans.
 */
@Service
public class RegistryProjectService {

    private final RegistryProjectRepository projectRepository;
    private final RegistryProjectImageRepository imageRepository;
    private final ScanService scanService;
    private final AuditService auditService;
    private final RegistryProjectWebhookService webhookService;
    private final ObjectMapper objectMapper = new ObjectMapper();

    public RegistryProjectService(RegistryProjectRepository projectRepository,
                                  RegistryProjectImageRepository imageRepository,
                                  ScanService scanService,
                                  AuditService auditService,
                                  @Lazy RegistryProjectWebhookService webhookService) {
        this.projectRepository = projectRepository;
        this.imageRepository = imageRepository;
        this.scanService = scanService;
        this.auditService = auditService;
        this.webhookService = webhookService;
    }

    public List<Map<String, Object>> list(UUID tenantId) {
        List<RegistryProjectEntity> rows = tenantId != null
                ? projectRepository.findByTenantIdOrderByCreatedAtDesc(tenantId)
                : projectRepository.findTop100ByOrderByCreatedAtDesc();
        return rows.stream().map(this::toView).toList();
    }

    public Map<String, Object> get(UUID id) {
        RegistryProjectEntity e = projectRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Registry project not found"));
        Map<String, Object> view = toView(e);
        view.put("images", images(id));
        view.put("cue", "Harbor product project — robots/replication/GC via /registries/projects/{id}/*");
        return view;
    }

    @Transactional
    public Map<String, Object> create(Map<String, Object> body, UUID tenantId, String actor) {
        String name = string(body, "name");
        String host = string(body, "registryHost");
        if (host == null || host.isBlank()) host = string(body, "host");
        String path = string(body, "projectPath");
        if (path == null || path.isBlank()) path = string(body, "project");
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("name is required");
        }
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("registryHost is required");
        }
        if (path == null || path.isBlank()) {
            path = name;
        }
        RegistryProjectEntity e = new RegistryProjectEntity();
        e.setId(UUID.randomUUID());
        e.setName(name.trim());
        e.setRegistryHost(host.trim().replaceAll("/+$", ""));
        e.setProjectPath(path.trim().replaceAll("^/+", "").replaceAll("/+$", ""));
        e.setCredentialsRef(string(body, "credentialsRef"));
        e.setTags(string(body, "tags"));
        e.setTenantId(tenantId);
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        projectRepository.save(e);
        auditService.record("REGISTRY_PROJECT_CREATED", actor, "RegistryProject", e.getId().toString(),
                e.getName(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "Harbor-lite registry project created");
        return out;
    }

    @Transactional
    public Map<String, Object> scan(UUID id, Map<String, Object> body, UUID tenantId, String actor) {
        RegistryProjectEntity e = projectRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Registry project not found"));
        String tags = body == null ? null : string(body, "tags");
        if (tags == null || tags.isBlank()) tags = e.getTags();
        boolean wait = body != null && Boolean.TRUE.equals(body.get("wait"));
        Map<String, String> options = new LinkedHashMap<>();
        if (tags != null && !tags.isBlank()) options.put("tags", tags);
        String target = e.getRegistryHost() + "/" + e.getProjectPath();
        ScanJobEntity job;
        if (wait) {
            job = scanService.createAndRun(ScanTargetType.REGISTRY, target, options, tenantId);
        } else {
            job = scanService.createScan(ScanTargetType.REGISTRY, target, options, tenantId);
            scanService.executeAsync(job.getId());
        }
        if (e.getLastScanId() != null) {
            e.setPriorScanId(e.getLastScanId());
        }
        e.setLastScanId(job.getId());
        e.setUpdatedAt(Instant.now());
        refreshImages(e, job);
        projectRepository.save(e);
        auditService.record("REGISTRY_PROJECT_SCAN", actor, "RegistryProject", id.toString(),
                "scanId=" + job.getId(), tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projectId", id.toString());
        out.put("scanId", job.getId().toString());
        out.put("status", job.getStatus().name());
        out.put("target", target);
        out.put("findingCount", job.getFindings() == null ? 0 : job.getFindings().size());
        // Wave 64 — fan-out project webhooks when scan finished synchronously
        if (wait) {
            try {
                Map<String, Object> notify = webhookService.notifyScan(id,
                        Map.of("dryRun", false, "scanId", job.getId().toString()));
                out.put("webhooks", notify);
            } catch (Exception ignored) {
            }
        }
        out.put("cue", "Enqueued REGISTRY scan for Harbor-lite project");
        return out;
    }

    public List<Map<String, Object>> images(UUID projectId) {
        projectRepository.findById(projectId)
                .orElseThrow(() -> new IllegalArgumentException("Registry project not found"));
        return imageRepository.findByProjectIdOrderByLastSeenAtDesc(projectId).stream().map(img -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", img.getId().toString());
            m.put("imageRef", img.getImageRef());
            m.put("tag", img.getTag());
            m.put("digest", img.getDigest());
            m.put("lastSeenAt", img.getLastSeenAt() == null ? null : img.getLastSeenAt().toString());
            return m;
        }).toList();
    }

    /** Wave 37 — Harbor project CVE / finding summary from last scan. */
    public Map<String, Object> vulnerabilities(UUID projectId) {
        RegistryProjectEntity e = projectRepository.findById(projectId)
                .orElseThrow(() -> new IllegalArgumentException("Registry project not found"));
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        List<Map<String, Object>> samples = new ArrayList<>();
        long total = 0;
        if (e.getLastScanId() != null) {
            List<FindingEntity> findings = scanService.findings(e.getLastScanId());
            for (FindingEntity f : findings) {
                total++;
                String sev = f.getSeverity() == null ? "INFO" : f.getSeverity().name();
                bySeverity.merge(sev, 1L, Long::sum);
                if (samples.size() < 30) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("id", f.getId().toString());
                    row.put("title", f.getTitle());
                    row.put("severity", sev);
                    row.put("cveId", f.getCveId());
                    row.put("packageName", f.getPackageName());
                    row.put("location", f.getLocation());
                    samples.add(row);
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projectId", e.getId().toString());
        out.put("name", e.getName());
        out.put("lastScanId", e.getLastScanId() == null ? null : e.getLastScanId().toString());
        out.put("findingCount", total);
        out.put("bySeverity", bySeverity);
        out.put("findings", samples);
        out.put("cue", "Harbor project vulnerability summary from last REGISTRY scan");
        return out;
    }

    /** Wave 42 — CVE severity trend vs prior REGISTRY scan. */
    public Map<String, Object> vulnerabilityTrend(UUID projectId) {
        RegistryProjectEntity e = projectRepository.findById(projectId)
                .orElseThrow(() -> new IllegalArgumentException("Registry project not found"));
        Map<String, Long> current = severityCounts(e.getLastScanId());
        Map<String, Long> prior = severityCounts(e.getPriorScanId());
        Map<String, Long> delta = new LinkedHashMap<>();
        for (String sev : List.of("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")) {
            long c = current.getOrDefault(sev, 0L);
            long p = prior.getOrDefault(sev, 0L);
            delta.put(sev, c - p);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projectId", e.getId().toString());
        out.put("name", e.getName());
        out.put("currentScanId", e.getLastScanId() == null ? null : e.getLastScanId().toString());
        out.put("priorScanId", e.getPriorScanId() == null ? null : e.getPriorScanId().toString());
        out.put("current", Map.of("bySeverity", current, "findingCount", current.values().stream().mapToLong(Long::longValue).sum()));
        out.put("prior", Map.of("bySeverity", prior, "findingCount", prior.values().stream().mapToLong(Long::longValue).sum()));
        out.put("delta", delta);
        out.put("cue", "Harbor project CVE trend vs prior REGISTRY scan");
        return out;
    }

    private Map<String, Long> severityCounts(UUID scanId) {
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        for (String sev : List.of("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")) {
            bySeverity.put(sev, 0L);
        }
        if (scanId == null) return bySeverity;
        for (FindingEntity f : scanService.findings(scanId)) {
            String sev = f.getSeverity() == null ? "INFO" : f.getSeverity().name();
            bySeverity.merge(sev, 1L, Long::sum);
        }
        return bySeverity;
    }

    private void refreshImages(RegistryProjectEntity project, ScanJobEntity job) {
        imageRepository.deleteByProjectId(project.getId());
        Set<String> refs = new LinkedHashSet<>();
        String base = project.getRegistryHost() + "/" + project.getProjectPath();
        if (job.getFindings() != null) {
            for (FindingEntity f : job.getFindings()) {
                if (f.getLocation() != null && !f.getLocation().isBlank()) {
                    refs.add(f.getLocation().trim());
                }
            }
        }
        if (refs.isEmpty()) {
            String tags = project.getTags();
            if (tags != null && !tags.isBlank()) {
                for (String t : tags.split(",")) {
                    if (!t.isBlank()) refs.add(base + ":" + t.trim());
                }
            } else {
                refs.add(base + ":latest");
            }
        }
        List<Map<String, String>> cache = new ArrayList<>();
        Instant now = Instant.now();
        for (String ref : refs) {
            if (cache.size() >= 50) break;
            RegistryProjectImageEntity img = new RegistryProjectImageEntity();
            img.setId(UUID.randomUUID());
            img.setProjectId(project.getId());
            img.setImageRef(ref);
            img.setTag(extractTag(ref));
            img.setDigest(extractDigest(ref));
            img.setLastSeenAt(now);
            imageRepository.save(img);
            Map<String, String> row = new LinkedHashMap<>();
            row.put("imageRef", ref);
            row.put("tag", img.getTag());
            cache.add(row);
        }
        try {
            project.setLastImagesJson(objectMapper.writeValueAsString(cache));
        } catch (Exception ignored) {
            project.setLastImagesJson("[]");
        }
    }

    private Map<String, Object> toView(RegistryProjectEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("name", e.getName());
        m.put("registryHost", e.getRegistryHost());
        m.put("projectPath", e.getProjectPath());
        m.put("target", e.getRegistryHost() + "/" + e.getProjectPath());
        m.put("credentialsRef", e.getCredentialsRef());
        m.put("tags", e.getTags());
        m.put("tenantId", e.getTenantId() == null ? null : e.getTenantId().toString());
        m.put("lastScanId", e.getLastScanId() == null ? null : e.getLastScanId().toString());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        return m;
    }

    private static String string(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String s = String.valueOf(body.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static String extractTag(String ref) {
        if (ref == null) return null;
        int at = ref.indexOf("@");
        if (at > 0) return null;
        int colon = ref.lastIndexOf(':');
        int slash = ref.lastIndexOf('/');
        if (colon > slash && colon > 0) return ref.substring(colon + 1);
        return "latest";
    }

    private static String extractDigest(String ref) {
        if (ref == null) return null;
        int at = ref.toLowerCase(Locale.ROOT).indexOf("@sha256:");
        if (at > 0) return ref.substring(at + 1);
        return null;
    }
}
