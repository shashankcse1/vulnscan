package com.vulnscan.engine.registry;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.RegistryImmutableTagEntity;
import com.vulnscan.core.entity.RegistryProjectEntity;
import com.vulnscan.core.entity.RegistryProjectImageEntity;
import com.vulnscan.core.entity.RegistryRetentionPolicyEntity;
import com.vulnscan.core.entity.RegistryRetentionRunEntity;
import com.vulnscan.core.repository.RegistryImmutableTagRepository;
import com.vulnscan.core.repository.RegistryProjectImageRepository;
import com.vulnscan.core.repository.RegistryProjectRepository;
import com.vulnscan.core.repository.RegistryRetentionPolicyRepository;
import com.vulnscan.core.repository.RegistryRetentionRunRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Wave 85 — Harbor tag retention + immutable tags (control plane catalog only; not blob daemon).
 */
@Service
public class RegistryRetentionService {

    private final RegistryProjectRepository projectRepository;
    private final RegistryProjectImageRepository imageRepository;
    private final RegistryRetentionPolicyRepository policyRepository;
    private final RegistryImmutableTagRepository immutableTagRepository;
    private final RegistryRetentionRunRepository runRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public RegistryRetentionService(RegistryProjectRepository projectRepository,
                                    RegistryProjectImageRepository imageRepository,
                                    RegistryRetentionPolicyRepository policyRepository,
                                    RegistryImmutableTagRepository immutableTagRepository,
                                    RegistryRetentionRunRepository runRepository,
                                    AuditService auditService) {
        this.projectRepository = projectRepository;
        this.imageRepository = imageRepository;
        this.policyRepository = policyRepository;
        this.immutableTagRepository = immutableTagRepository;
        this.runRepository = runRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projects", projectRepository.count());
        out.put("policies", policyRepository.count());
        out.put("policiesEnabled", policyRepository.countByEnabledTrue());
        out.put("immutableRules", immutableTagRepository.count());
        out.put("runs", runRepository.count());
        long immutableImages = imageRepository.findAll().stream().filter(RegistryProjectImageEntity::isImmutable).count();
        out.put("immutableImages", immutableImages);
        out.put("cue", "Harbor retention + immutable tags summary (Wave 85; not blob daemon)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getPolicy(UUID projectId) {
        requireProject(projectId);
        RegistryRetentionPolicyEntity p = policyRepository.findByProjectId(projectId).orElse(null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projectId", projectId.toString());
        out.put("configured", p != null);
        out.put("policy", p == null ? defaultPolicyView(projectId) : policyView(p));
        out.put("cue", "Harbor retention policy (Wave 85)");
        return out;
    }

    @Transactional
    public Map<String, Object> upsertPolicy(UUID projectId, Map<String, Object> body, String actor, UUID tenantId) {
        requireProject(projectId);
        RegistryRetentionPolicyEntity e = policyRepository.findByProjectId(projectId)
                .orElseGet(RegistryRetentionPolicyEntity::new);
        boolean created = e.getId() == null;
        if (created) {
            e.setId(UUID.randomUUID());
            e.setProjectId(projectId);
            e.setCreatedAt(Instant.now());
            e.setCreatedBy(actor);
            e.setTenantId(tenantId);
        }
        e.setName(body != null && body.get("name") != null
                ? String.valueOf(body.get("name")).trim() : "default-retention");
        e.setEnabled(body == null || body.get("enabled") == null
                || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        e.setKeepLastN(parseInt(body == null ? null : body.get("keepLastN"), 10, 1, 500));
        e.setKeepDays(parseInt(body == null ? null : body.get("keepDays"), 30, 0, 3650));
        String tagPattern = body != null && body.get("tagPattern") != null
                ? String.valueOf(body.get("tagPattern")) : ".*";
        validateRegex(tagPattern);
        e.setTagPattern(tagPattern);
        if (body != null && body.containsKey("excludePattern")) {
            String excl = body.get("excludePattern") == null ? null : String.valueOf(body.get("excludePattern"));
            if (excl != null && !excl.isBlank()) validateRegex(excl);
            e.setExcludePattern(excl == null || excl.isBlank() ? null : excl);
        }
        e.setAlwaysKeepLatest(body == null || body.get("alwaysKeepLatest") == null
                || Boolean.parseBoolean(String.valueOf(body.get("alwaysKeepLatest"))));
        e.setSource(body != null && body.get("source") != null ? String.valueOf(body.get("source")) : "MANUAL");
        e.setUpdatedAt(Instant.now());
        policyRepository.save(e);
        auditService.record(created ? "REGISTRY_RETENTION_CREATED" : "REGISTRY_RETENTION_UPDATED",
                actor, "RegistryRetentionPolicy", e.getId().toString(), e.getName(), tenantId);
        Map<String, Object> out = policyView(e);
        out.put("cue", created ? "Retention policy created" : "Retention policy updated");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> preview(UUID projectId) {
        return evaluate(projectId, true, false, "preview", null);
    }

    @Transactional
    public Map<String, Object> execute(UUID projectId, Map<String, Object> body, String actor, UUID tenantId) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> result = evaluate(projectId, dryRun, true, actor, tenantId);
        auditService.record("REGISTRY_RETENTION_EXECUTE", actor, "RegistryProject", projectId.toString(),
                "deleted=" + result.get("deleted") + " dryRun=" + dryRun, tenantId);
        return result;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listImmutable(UUID projectId) {
        requireProject(projectId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (RegistryImmutableTagEntity e : immutableTagRepository.findByProjectIdOrderByCreatedAtDesc(projectId)) {
            items.add(immutableView(e));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Immutable tag patterns (Wave 85)");
        return out;
    }

    @Transactional
    public Map<String, Object> addImmutable(UUID projectId, Map<String, Object> body, String actor, UUID tenantId) {
        requireProject(projectId);
        if (body == null || body.get("tagPattern") == null || String.valueOf(body.get("tagPattern")).isBlank()) {
            throw new IllegalArgumentException("tagPattern required");
        }
        String pattern = String.valueOf(body.get("tagPattern")).trim();
        validateRegex(pattern);
        RegistryImmutableTagEntity e = immutableTagRepository.findByProjectIdAndTagPattern(projectId, pattern)
                .orElseGet(RegistryImmutableTagEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setProjectId(projectId);
            e.setCreatedAt(Instant.now());
            e.setCreatedBy(actor);
            e.setTenantId(tenantId);
        }
        e.setTagPattern(pattern);
        e.setEnabled(body.get("enabled") == null || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        e.setReason(body.get("reason") == null ? null : String.valueOf(body.get("reason")));
        immutableTagRepository.save(e);
        // mark matching catalog images
        int marked = markImmutableImages(projectId, pattern, true);
        auditService.record("REGISTRY_IMMUTABLE_TAG", actor, "RegistryImmutableTag",
                e.getId().toString(), pattern, tenantId);
        Map<String, Object> out = immutableView(e);
        out.put("imagesMarked", marked);
        out.put("cue", "Immutable tag pattern upserted");
        return out;
    }

    @Transactional
    public Map<String, Object> deleteImmutable(UUID projectId, UUID ruleId, String actor, UUID tenantId) {
        RegistryImmutableTagEntity e = immutableTagRepository.findByIdAndProjectId(ruleId, projectId)
                .orElseThrow(() -> new IllegalArgumentException("Immutable tag rule not found"));
        String pattern = e.getTagPattern();
        immutableTagRepository.delete(e);
        // unmark only if no other rule matches
        int unmarked = 0;
        for (RegistryProjectImageEntity img : imageRepository.findByProjectIdOrderByLastSeenAtDesc(projectId)) {
            if (!img.isImmutable()) continue;
            String tag = img.getTag() == null ? "" : img.getTag();
            if (!matchesAnyImmutable(projectId, tag)) {
                img.setImmutable(false);
                imageRepository.save(img);
                unmarked++;
            }
        }
        auditService.record("REGISTRY_IMMUTABLE_DELETED", actor, "RegistryImmutableTag",
                ruleId.toString(), pattern, tenantId);
        return Map.of("deleted", true, "id", ruleId.toString(), "imagesUnmarked", unmarked,
                "cue", "Immutable tag rule deleted");
    }

    @Transactional(readOnly = true)
    public Map<String, Object> evaluateImmutable(UUID projectId, Map<String, Object> body) {
        requireProject(projectId);
        String tag = body == null || body.get("tag") == null ? "" : String.valueOf(body.get("tag")).trim();
        if (tag.isBlank()) throw new IllegalArgumentException("tag required");
        boolean immutable = matchesAnyImmutable(projectId, tag)
                || imageRepository.findByProjectIdOrderByLastSeenAtDesc(projectId).stream()
                .anyMatch(i -> tag.equals(i.getTag()) && i.isImmutable());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projectId", projectId.toString());
        out.put("tag", tag);
        out.put("immutable", immutable);
        out.put("overwriteAllowed", !immutable);
        out.put("cue", immutable
                ? "Tag is immutable — overwrite blocked (control-plane cue)"
                : "Tag may be overwritten");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listRuns(UUID projectId, int limit) {
        requireProject(projectId);
        int lim = Math.max(1, Math.min(limit, 50));
        List<Map<String, Object>> items = new ArrayList<>();
        for (RegistryRetentionRunEntity r : runRepository.findByProjectIdOrderByCreatedAtDesc(projectId)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("dryRun", r.isDryRun());
            m.put("candidates", r.getCandidates());
            m.put("deleted", r.getDeleted());
            m.put("protected", r.getProtectedCount());
            m.put("actor", r.getActor());
            m.put("at", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            items.add(m);
            if (items.size() >= lim) break;
        }
        return Map.of("count", items.size(), "items", items, "cue", "Retention runs");
    }

    private Map<String, Object> evaluate(UUID projectId, boolean dryRun, boolean persistRun,
                                         String actor, UUID tenantId) {
        requireProject(projectId);
        RegistryRetentionPolicyEntity policy = policyRepository.findByProjectId(projectId).orElse(null);
        if (policy == null && persistRun) {
            Map<String, Object> seed = new LinkedHashMap<>();
            seed.put("name", "default-retention");
            seed.put("keepLastN", 3);
            seed.put("keepDays", 30);
            seed.put("tagPattern", ".*");
            seed.put("alwaysKeepLatest", true);
            seed.put("source", "SEED");
            upsertPolicy(projectId, seed, actor == null ? "system" : actor, tenantId);
            policy = policyRepository.findByProjectId(projectId).orElseThrow();
        }
        if (policy == null) {
            policy = new RegistryRetentionPolicyEntity();
            policy.setId(UUID.randomUUID());
            policy.setProjectId(projectId);
            policy.setName("default-retention");
            policy.setEnabled(true);
            policy.setKeepLastN(3);
            policy.setKeepDays(30);
            policy.setTagPattern(".*");
            policy.setAlwaysKeepLatest(true);
            policy.setSource("EPHEMERAL");
        }

        List<RegistryProjectImageEntity> images =
                new ArrayList<>(imageRepository.findByProjectIdOrderByLastSeenAtDesc(projectId));
        images.sort(Comparator.comparing(RegistryProjectImageEntity::getLastSeenAt,
                Comparator.nullsLast(Comparator.naturalOrder())).reversed());

        Pattern include = compileSafe(policy.getTagPattern(), ".*");
        Pattern exclude = policy.getExcludePattern() == null || policy.getExcludePattern().isBlank()
                ? null : compileSafe(policy.getExcludePattern(), null);

        Instant cutoff = policy.getKeepDays() <= 0 ? null
                : Instant.now().minus(policy.getKeepDays(), ChronoUnit.DAYS);

        List<RegistryProjectImageEntity> inScope = new ArrayList<>();
        for (RegistryProjectImageEntity img : images) {
            String tag = img.getTag() == null ? "" : img.getTag();
            if (!include.matcher(tag).matches()) continue;
            if (exclude != null && exclude.matcher(tag).matches()) continue;
            inScope.add(img);
        }

        List<Map<String, Object>> protectedTags = new ArrayList<>();
        List<Map<String, Object>> candidates = new ArrayList<>();
        int keptRecent = 0;
        for (int i = 0; i < inScope.size(); i++) {
            RegistryProjectImageEntity img = inScope.get(i);
            String tag = img.getTag() == null ? "" : img.getTag();
            String reason = null;
            if (img.isImmutable() || matchesAnyImmutable(projectId, tag)) {
                reason = "immutable";
            } else if (policy.isAlwaysKeepLatest() && "latest".equalsIgnoreCase(tag)) {
                reason = "alwaysKeepLatest";
            } else if (keptRecent < policy.getKeepLastN()) {
                reason = "keepLastN";
                keptRecent++;
            } else if (cutoff != null && img.getLastSeenAt() != null && img.getLastSeenAt().isAfter(cutoff)) {
                reason = "keepDays";
            }
            Map<String, Object> row = imageRow(img);
            if (reason != null) {
                row.put("protectReason", reason);
                protectedTags.add(row);
            } else {
                row.put("action", "delete");
                candidates.add(row);
            }
        }

        int deleted = 0;
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                UUID id = UUID.fromString(String.valueOf(c.get("id")));
                imageRepository.findById(id).ifPresent(imageRepository::delete);
                deleted++;
            }
        }

        String runId = null;
        if (persistRun) {
            RegistryRetentionRunEntity run = new RegistryRetentionRunEntity();
            run.setId(UUID.randomUUID());
            run.setProjectId(projectId);
            run.setPolicyId("EPHEMERAL".equals(policy.getSource()) ? null : policy.getId());
            run.setDryRun(dryRun);
            run.setCandidates(candidates.size());
            run.setDeleted(dryRun ? 0 : deleted);
            run.setProtectedCount(protectedTags.size());
            run.setActor(actor);
            run.setCreatedAt(Instant.now());
            try {
                run.setDetailJson(mapper.writeValueAsString(Map.of(
                        "candidates", candidates.stream().limit(20).toList(),
                        "protected", protectedTags.stream().limit(20).toList())));
            } catch (Exception ignored) {
            }
            runRepository.save(run);
            runId = run.getId().toString();
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("projectId", projectId.toString());
        out.put("policyId", "EPHEMERAL".equals(policy.getSource()) ? null : policy.getId().toString());
        out.put("imagesConsidered", inScope.size());
        out.put("candidates", candidates.size());
        out.put("deleted", dryRun ? 0 : deleted);
        out.put("wouldDelete", dryRun ? candidates.size() : 0);
        out.put("protected", protectedTags.size());
        out.put("candidateItems", candidates);
        out.put("protectedItems", protectedTags);
        out.put("runId", runId);
        out.put("cue", dryRun
                ? "Retention preview — set dryRun:false to remove catalog tags (not registry blobs)"
                : "Retention executed — catalog tags removed (control plane only)");
        return out;
    }

    private int markImmutableImages(UUID projectId, String pattern, boolean immutable) {
        Pattern p = compileSafe(pattern, null);
        if (p == null) return 0;
        int n = 0;
        for (RegistryProjectImageEntity img : imageRepository.findByProjectIdOrderByLastSeenAtDesc(projectId)) {
            String tag = img.getTag() == null ? "" : img.getTag();
            if (p.matcher(tag).matches()) {
                img.setImmutable(immutable);
                imageRepository.save(img);
                n++;
            }
        }
        return n;
    }

    private boolean matchesAnyImmutable(UUID projectId, String tag) {
        for (RegistryImmutableTagEntity r : immutableTagRepository.findByProjectIdOrderByCreatedAtDesc(projectId)) {
            if (!r.isEnabled()) continue;
            try {
                if (Pattern.compile(r.getTagPattern()).matcher(tag).matches()) return true;
            } catch (PatternSyntaxException ignored) {
            }
        }
        return false;
    }

    private RegistryProjectEntity requireProject(UUID projectId) {
        return projectRepository.findById(projectId)
                .orElseThrow(() -> new IllegalArgumentException("Registry project not found"));
    }

    private Map<String, Object> policyView(RegistryRetentionPolicyEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("projectId", e.getProjectId().toString());
        m.put("name", e.getName());
        m.put("enabled", e.isEnabled());
        m.put("keepLastN", e.getKeepLastN());
        m.put("keepDays", e.getKeepDays());
        m.put("tagPattern", e.getTagPattern());
        m.put("excludePattern", e.getExcludePattern());
        m.put("alwaysKeepLatest", e.isAlwaysKeepLatest());
        m.put("source", e.getSource());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        return m;
    }

    private Map<String, Object> defaultPolicyView(UUID projectId) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("projectId", projectId.toString());
        m.put("name", "default-retention");
        m.put("enabled", true);
        m.put("keepLastN", 10);
        m.put("keepDays", 30);
        m.put("tagPattern", ".*");
        m.put("alwaysKeepLatest", true);
        m.put("configured", false);
        return m;
    }

    private Map<String, Object> immutableView(RegistryImmutableTagEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("projectId", e.getProjectId().toString());
        m.put("tagPattern", e.getTagPattern());
        m.put("enabled", e.isEnabled());
        m.put("reason", e.getReason());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        return m;
    }

    private Map<String, Object> imageRow(RegistryProjectImageEntity img) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", img.getId().toString());
        m.put("tag", img.getTag());
        m.put("imageRef", img.getImageRef());
        m.put("digest", img.getDigest());
        m.put("immutable", img.isImmutable());
        m.put("lastSeenAt", img.getLastSeenAt() == null ? null : img.getLastSeenAt().toString());
        return m;
    }

    private static void validateRegex(String regex) {
        try {
            Pattern.compile(regex);
        } catch (PatternSyntaxException e) {
            throw new IllegalArgumentException("invalid regex: " + e.getDescription());
        }
    }

    private static Pattern compileSafe(String regex, String fallback) {
        try {
            return Pattern.compile(regex == null ? ".*" : regex);
        } catch (PatternSyntaxException e) {
            if (fallback == null) return null;
            return Pattern.compile(fallback);
        }
    }

    private static int parseInt(Object o, int def, int min, int max) {
        if (o == null) return def;
        try {
            int v = Integer.parseInt(String.valueOf(o));
            return Math.max(min, Math.min(max, v));
        } catch (Exception e) {
            return def;
        }
    }
}
