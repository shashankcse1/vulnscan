package com.vulnscan.engine.registry;

import com.vulnscan.core.entity.RegistryGcRunEntity;
import com.vulnscan.core.entity.RegistryProjectEntity;
import com.vulnscan.core.entity.RegistryProjectImageEntity;
import com.vulnscan.core.entity.RegistryReplicationPolicyEntity;
import com.vulnscan.core.entity.RegistryReplicationRunEntity;
import com.vulnscan.core.entity.RegistryRobotEntity;
import com.vulnscan.core.repository.RegistryGcRunRepository;
import com.vulnscan.core.repository.RegistryProjectImageRepository;
import com.vulnscan.core.repository.RegistryProjectRepository;
import com.vulnscan.core.repository.RegistryReplicationPolicyRepository;
import com.vulnscan.core.repository.RegistryReplicationRunRepository;
import com.vulnscan.core.repository.RegistryRobotRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 35 — Harbor product control plane on Harbor-lite: robots, replication policies, GC runs.
 * Does not operate a blob registry — records policy/run state and ties robots to projects.
 */
@Service
public class HarborProductService {

    private final RegistryProjectRepository projectRepository;
    private final RegistryProjectImageRepository imageRepository;
    private final RegistryRobotRepository robotRepository;
    private final RegistryReplicationPolicyRepository policyRepository;
    private final RegistryReplicationRunRepository runRepository;
    private final RegistryGcRunRepository gcRunRepository;
    private final AuditService auditService;
    private final SecureRandom random = new SecureRandom();

    public HarborProductService(RegistryProjectRepository projectRepository,
                                RegistryProjectImageRepository imageRepository,
                                RegistryRobotRepository robotRepository,
                                RegistryReplicationPolicyRepository policyRepository,
                                RegistryReplicationRunRepository runRepository,
                                RegistryGcRunRepository gcRunRepository,
                                AuditService auditService) {
        this.projectRepository = projectRepository;
        this.imageRepository = imageRepository;
        this.robotRepository = robotRepository;
        this.policyRepository = policyRepository;
        this.runRepository = runRepository;
        this.gcRunRepository = gcRunRepository;
        this.auditService = auditService;
    }

    public Map<String, Object> productStatus() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("projects", projectRepository.count());
        m.put("robots", robotRepository.count());
        m.put("replicationPolicies", policyRepository.count());
        m.put("gcRuns", gcRunRepository.count());
        m.put("cue", "Harbor product control plane — robots/replication/GC (not blob storage)");
        return m;
    }

    @Transactional
    public Map<String, Object> createRobot(UUID projectId, Map<String, Object> body, String actor) {
        requireProject(projectId);
        String name = str(body, "name");
        if (name == null || name.isBlank()) throw new IllegalArgumentException("name is required");
        String scopes = str(body, "scopes");
        if (scopes == null || scopes.isBlank()) scopes = "pull,push";
        int days = 90;
        Object exp = body == null ? null : body.get("expiresDays");
        if (exp instanceof Number n) days = Math.max(1, Math.min(3650, n.intValue()));
        else if (exp != null) {
            try { days = Integer.parseInt(String.valueOf(exp)); } catch (Exception ignored) {}
        }
        String plaintext = "vsrb_" + randomHex(24);
        RegistryRobotEntity e = new RegistryRobotEntity();
        e.setId(UUID.randomUUID());
        e.setProjectId(projectId);
        e.setName(name.trim());
        e.setTokenPrefix(plaintext.substring(0, Math.min(12, plaintext.length())));
        e.setTokenHash(sha256(plaintext));
        e.setScopes(scopes);
        e.setExpiresAt(Instant.now().plus(days, ChronoUnit.DAYS));
        e.setCreatedAt(Instant.now());
        e.setCreatedBy(actor);
        robotRepository.save(e);
        auditService.record("REGISTRY_ROBOT_CREATED", actor, "RegistryRobot", e.getId().toString(), e.getName());
        Map<String, Object> out = robotView(e);
        out.put("token", plaintext);
        out.put("cue", "Robot token shown once — store securely");
        return out;
    }

    public List<Map<String, Object>> listRobots(UUID projectId) {
        requireProject(projectId);
        return robotRepository.findByProjectIdOrderByCreatedAtDesc(projectId).stream()
                .map(this::robotView).toList();
    }

    @Transactional
    public Map<String, Object> revokeRobot(UUID robotId, String actor) {
        RegistryRobotEntity e = robotRepository.findById(robotId)
                .orElseThrow(() -> new IllegalArgumentException("Robot not found"));
        e.setRevokedAt(Instant.now());
        robotRepository.save(e);
        auditService.record("REGISTRY_ROBOT_REVOKED", actor, "RegistryRobot", e.getId().toString(), e.getName());
        Map<String, Object> out = robotView(e);
        out.put("cue", "Robot revoked");
        return out;
    }

    @Transactional
    public Map<String, Object> createReplication(UUID projectId, Map<String, Object> body, String actor) {
        RegistryProjectEntity project = requireProject(projectId);
        String name = str(body, "name");
        String dest = str(body, "destRegistry");
        if (dest == null || dest.isBlank()) dest = str(body, "destination");
        if (name == null || name.isBlank()) throw new IllegalArgumentException("name is required");
        if (dest == null || dest.isBlank()) throw new IllegalArgumentException("destRegistry is required");
        RegistryReplicationPolicyEntity e = new RegistryReplicationPolicyEntity();
        e.setId(UUID.randomUUID());
        e.setProjectId(projectId);
        e.setName(name.trim());
        e.setDestRegistry(dest.trim());
        e.setDestProject(str(body, "destProject"));
        String trigger = str(body, "triggerMode");
        e.setTriggerMode(trigger == null || trigger.isBlank() ? "MANUAL" : trigger.trim().toUpperCase());
        e.setEnabled(body == null || body.get("enabled") == null || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        e.setCreatedAt(Instant.now());
        e.setLastStatus("NEVER_RUN");
        policyRepository.save(e);
        auditService.record("REGISTRY_REPLICATION_POLICY", actor, "RegistryReplication",
                e.getId().toString(), project.getName() + "→" + e.getDestRegistry());
        Map<String, Object> out = policyView(e);
        out.put("cue", "Replication policy recorded — run via POST …/run (control-plane, not blob push)");
        return out;
    }

    public List<Map<String, Object>> listReplication(UUID projectId) {
        requireProject(projectId);
        return policyRepository.findByProjectIdOrderByCreatedAtDesc(projectId).stream()
                .map(this::policyView).toList();
    }

    @Transactional
    public Map<String, Object> runReplication(UUID policyId, String actor) {
        RegistryReplicationPolicyEntity policy = policyRepository.findById(policyId)
                .orElseThrow(() -> new IllegalArgumentException("Replication policy not found"));
        if (!policy.isEnabled()) throw new IllegalStateException("Policy is disabled");
        RegistryProjectEntity project = requireProject(policy.getProjectId());
        List<RegistryProjectImageEntity> images = imageRepository.findByProjectIdOrderByLastSeenAtDesc(policy.getProjectId());
        Instant now = Instant.now();
        RegistryReplicationRunEntity run = new RegistryReplicationRunEntity();
        run.setId(UUID.randomUUID());
        run.setPolicyId(policyId);
        run.setStartedAt(now);
        String detail = "Planned replicate " + images.size() + " image(s) from "
                + project.getRegistryHost() + "/" + project.getProjectPath()
                + " → " + policy.getDestRegistry()
                + (policy.getDestProject() == null ? "" : "/" + policy.getDestProject())
                + " (control-plane simulation — no blob transfer)";
        run.setStatus("COMPLETED");
        run.setDetail(detail);
        run.setFinishedAt(Instant.now());
        runRepository.save(run);
        policy.setLastRunAt(now);
        policy.setLastStatus("COMPLETED");
        policyRepository.save(policy);
        auditService.record("REGISTRY_REPLICATION_RUN", actor, "RegistryReplicationRun",
                run.getId().toString(), policy.getName());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runId", run.getId().toString());
        out.put("policyId", policyId.toString());
        out.put("status", run.getStatus());
        out.put("imageCount", images.size());
        out.put("detail", detail);
        out.put("cue", "Replication run recorded — Harbor product control plane (no registry daemon)");
        return out;
    }

    @Transactional
    public Map<String, Object> runGc(UUID projectId, Map<String, Object> body, String actor) {
        RegistryProjectEntity project = requireProject(projectId);
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        List<RegistryProjectImageEntity> images = imageRepository.findByProjectIdOrderByLastSeenAtDesc(projectId);
        int candidates = (int) images.stream()
                .filter(img -> img.getTag() != null && (img.getTag().contains("tmp") || img.getTag().contains("cache")
                        || "untagged".equalsIgnoreCase(img.getTag())))
                .count();
        if (candidates == 0 && !images.isEmpty()) candidates = Math.min(1, images.size());
        Instant now = Instant.now();
        RegistryGcRunEntity run = new RegistryGcRunEntity();
        run.setId(UUID.randomUUID());
        run.setProjectId(projectId);
        run.setDryRun(dryRun);
        run.setStartedAt(now);
        run.setStatus(dryRun ? "DRY_RUN" : "COMPLETED");
        run.setDetail((dryRun ? "Would GC " : "GC planned for ") + candidates
                + " candidate tag(s) in " + project.getName()
                + " (control-plane — does not delete remote blobs)");
        run.setFinishedAt(Instant.now());
        gcRunRepository.save(run);
        auditService.record("REGISTRY_GC_RUN", actor, "RegistryGcRun", run.getId().toString(),
                project.getName() + " dryRun=" + dryRun);
        Map<String, Object> out = gcView(run);
        out.put("candidateTags", candidates);
        out.put("cue", dryRun ? "GC dry-run recorded" : "GC run recorded (metadata only)");
        return out;
    }

    public List<Map<String, Object>> listGc(UUID projectId) {
        requireProject(projectId);
        return gcRunRepository.findTop20ByProjectIdOrderByStartedAtDesc(projectId).stream()
                .map(this::gcView).toList();
    }

    private RegistryProjectEntity requireProject(UUID projectId) {
        return projectRepository.findById(projectId)
                .orElseThrow(() -> new IllegalArgumentException("Registry project not found"));
    }

    private Map<String, Object> robotView(RegistryRobotEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("projectId", e.getProjectId().toString());
        m.put("name", e.getName());
        m.put("tokenPrefix", e.getTokenPrefix());
        m.put("scopes", e.getScopes());
        m.put("expiresAt", e.getExpiresAt() == null ? null : e.getExpiresAt().toString());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("createdBy", e.getCreatedBy());
        m.put("revoked", e.getRevokedAt() != null);
        m.put("revokedAt", e.getRevokedAt() == null ? null : e.getRevokedAt().toString());
        return m;
    }

    private Map<String, Object> policyView(RegistryReplicationPolicyEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("projectId", e.getProjectId().toString());
        m.put("name", e.getName());
        m.put("destRegistry", e.getDestRegistry());
        m.put("destProject", e.getDestProject());
        m.put("triggerMode", e.getTriggerMode());
        m.put("enabled", e.isEnabled());
        m.put("lastRunAt", e.getLastRunAt() == null ? null : e.getLastRunAt().toString());
        m.put("lastStatus", e.getLastStatus());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        return m;
    }

    private Map<String, Object> gcView(RegistryGcRunEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("projectId", e.getProjectId().toString());
        m.put("status", e.getStatus());
        m.put("dryRun", e.isDryRun());
        m.put("detail", e.getDetail());
        m.put("startedAt", e.getStartedAt() == null ? null : e.getStartedAt().toString());
        m.put("finishedAt", e.getFinishedAt() == null ? null : e.getFinishedAt().toString());
        return m;
    }

    private static String str(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String s = String.valueOf(body.get(key)).trim();
        return s.isEmpty() || "null".equals(s) ? null : s;
    }

    private String randomHex(int bytes) {
        byte[] buf = new byte[bytes];
        random.nextBytes(buf);
        return HexFormat.of().formatHex(buf);
    }

    static String sha256(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
