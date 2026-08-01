package com.vulnscan.engine.registry;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RegistryCveAllowlistItemEntity;
import com.vulnscan.core.entity.RegistryProjectEntity;
import com.vulnscan.core.repository.RegistryCveAllowlistItemRepository;
import com.vulnscan.core.repository.RegistryProjectRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.service.ScanService;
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
 * Wave 64 — Harbor per-project CVE allowlist (goharbor project CVE allowlist lite).
 */
@Service
public class RegistryCveAllowlistService {

    private final RegistryCveAllowlistItemRepository itemRepository;
    private final RegistryProjectRepository projectRepository;
    private final ScanService scanService;
    private final AuditService auditService;

    public RegistryCveAllowlistService(RegistryCveAllowlistItemRepository itemRepository,
                                       RegistryProjectRepository projectRepository,
                                       ScanService scanService,
                                       AuditService auditService) {
        this.itemRepository = itemRepository;
        this.projectRepository = projectRepository;
        this.scanService = scanService;
        this.auditService = auditService;
    }

    public Map<String, Object> getAllowlist(UUID projectId) {
        RegistryProjectEntity p = requireProject(projectId);
        List<Map<String, Object>> items = itemRepository.findByProjectIdOrderByCreatedAtDesc(projectId).stream()
                .map(this::toView).toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projectId", projectId.toString());
        out.put("name", p.getName());
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Harbor per-project CVE allowlist — overrides during vuln evaluation");
        return out;
    }

    /** Active (non-expired) CVE IDs for a project. */
    public Set<String> activeCveIds(UUID projectId) {
        Instant now = Instant.now();
        Set<String> out = new LinkedHashSet<>();
        for (RegistryCveAllowlistItemEntity e : itemRepository.findByProjectIdOrderByCreatedAtDesc(projectId)) {
            if (e.getExpiresAt() != null && e.getExpiresAt().isBefore(now)) continue;
            if (e.getCveId() != null && !e.getCveId().isBlank()) {
                out.add(e.getCveId().trim().toUpperCase(Locale.ROOT));
            }
        }
        return out;
    }

    public boolean isAllowlisted(UUID projectId, String cveId) {
        if (cveId == null || cveId.isBlank()) return false;
        return activeCveIds(projectId).contains(cveId.trim().toUpperCase(Locale.ROOT));
    }

    @Transactional
    public Map<String, Object> putAllowlist(UUID projectId, Map<String, Object> body, String actor, UUID tenantId) {
        requireProject(projectId);
        List<String> cves = extractCves(body);
        Instant expiresAt = parseInstant(body == null ? null : body.get("expiresAt"));
        String reason = body == null || body.get("reason") == null ? null : String.valueOf(body.get("reason"));

        // Replace set (Harbor PUT-style)
        for (RegistryCveAllowlistItemEntity existing : itemRepository.findByProjectIdOrderByCreatedAtDesc(projectId)) {
            itemRepository.delete(existing);
        }
        int added = 0;
        for (String cve : cves) {
            RegistryCveAllowlistItemEntity e = new RegistryCveAllowlistItemEntity();
            e.setId(UUID.randomUUID());
            e.setProjectId(projectId);
            e.setCveId(cve);
            e.setReason(reason);
            e.setExpiresAt(expiresAt);
            e.setCreatedAt(Instant.now());
            e.setCreatedBy(actor);
            e.setTenantId(tenantId);
            itemRepository.save(e);
            added++;
        }
        auditService.record("REGISTRY_CVE_ALLOWLIST_PUT", actor, "RegistryProject",
                projectId.toString(), "items=" + added, tenantId);
        Map<String, Object> out = getAllowlist(projectId);
        out.put("replaced", added);
        out.put("cue", "CVE allowlist replaced (Harbor project allowlist style)");
        return out;
    }

    @Transactional
    public Map<String, Object> addItem(UUID projectId, Map<String, Object> body, String actor, UUID tenantId) {
        requireProject(projectId);
        if (body == null || body.get("cveId") == null || String.valueOf(body.get("cveId")).isBlank()) {
            throw new IllegalArgumentException("cveId is required");
        }
        String cve = String.valueOf(body.get("cveId")).trim().toUpperCase(Locale.ROOT);
        RegistryCveAllowlistItemEntity e = itemRepository.findByProjectIdAndCveId(projectId, cve)
                .orElseGet(RegistryCveAllowlistItemEntity::new);
        boolean isNew = e.getId() == null;
        if (isNew) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setProjectId(projectId);
            e.setTenantId(tenantId);
            e.setCreatedBy(actor);
        }
        e.setCveId(cve);
        if (body.get("packageName") != null) e.setPackageName(String.valueOf(body.get("packageName")));
        if (body.get("reason") != null) e.setReason(String.valueOf(body.get("reason")));
        if (body.get("expiresAt") != null) e.setExpiresAt(parseInstant(body.get("expiresAt")));
        itemRepository.save(e);
        auditService.record("REGISTRY_CVE_ALLOWLIST_ADD", actor, "RegistryProject",
                projectId.toString(), cve, tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", isNew ? "CVE added to project allowlist" : "CVE allowlist item updated");
        return out;
    }

    @Transactional
    public Map<String, Object> deleteItem(UUID projectId, UUID itemId, String actor, UUID tenantId) {
        requireProject(projectId);
        RegistryCveAllowlistItemEntity e = itemRepository.findById(itemId)
                .orElseThrow(() -> new IllegalArgumentException("Allowlist item not found"));
        if (!projectId.equals(e.getProjectId())) {
            throw new IllegalArgumentException("Allowlist item does not belong to project");
        }
        itemRepository.delete(e);
        auditService.record("REGISTRY_CVE_ALLOWLIST_DELETE", actor, "RegistryProject",
                projectId.toString(), e.getCveId(), tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("deleted", true);
        out.put("itemId", itemId.toString());
        out.put("cveId", e.getCveId());
        out.put("remaining", itemRepository.countByProjectId(projectId));
        out.put("cue", "CVE removed from project allowlist");
        return out;
    }

    /** Preview how allowlist would filter last scan findings. */
    public Map<String, Object> preview(UUID projectId) {
        RegistryProjectEntity p = requireProject(projectId);
        Set<String> allowed = activeCveIds(projectId);
        List<FindingEntity> findings = p.getLastScanId() == null
                ? List.of() : scanService.findings(p.getLastScanId());
        int open = 0, allowlisted = 0, effectiveOpen = 0;
        List<Map<String, Object>> matched = new ArrayList<>();
        for (FindingEntity f : findings) {
            if (f.getStatus() == FindingStatus.FIXED) continue;
            open++;
            String cve = f.getCveId() == null ? "" : f.getCveId().trim().toUpperCase(Locale.ROOT);
            if (!cve.isBlank() && allowed.contains(cve)) {
                allowlisted++;
                if (matched.size() < 20) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("findingId", f.getId().toString());
                    row.put("cveId", f.getCveId());
                    row.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
                    row.put("packageName", f.getPackageName());
                    matched.add(row);
                }
            } else {
                effectiveOpen++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projectId", projectId.toString());
        out.put("lastScanId", p.getLastScanId() == null ? null : p.getLastScanId().toString());
        out.put("allowlistCount", allowed.size());
        out.put("open", open);
        out.put("allowlisted", allowlisted);
        out.put("effectiveOpen", effectiveOpen);
        out.put("matched", matched);
        out.put("cue", "Allowlist preview vs last REGISTRY scan (Harbor-style ignore)");
        return out;
    }

    private RegistryProjectEntity requireProject(UUID projectId) {
        return projectRepository.findById(projectId)
                .orElseThrow(() -> new IllegalArgumentException("Registry project not found"));
    }

    private Map<String, Object> toView(RegistryCveAllowlistItemEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("projectId", e.getProjectId().toString());
        m.put("cveId", e.getCveId());
        m.put("packageName", e.getPackageName());
        m.put("reason", e.getReason());
        m.put("expiresAt", e.getExpiresAt() == null ? null : e.getExpiresAt().toString());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("createdBy", e.getCreatedBy());
        boolean expired = e.getExpiresAt() != null && e.getExpiresAt().isBefore(Instant.now());
        m.put("expired", expired);
        m.put("active", !expired);
        return m;
    }

    private static List<String> extractCves(Map<String, Object> body) {
        Set<String> out = new LinkedHashSet<>();
        if (body == null) return List.of();
        Object items = body.get("items");
        if (items instanceof List<?> list) {
            for (Object o : list) {
                if (o instanceof Map<?, ?> m && m.get("cve_id") != null) {
                    out.add(String.valueOf(m.get("cve_id")).trim().toUpperCase(Locale.ROOT));
                } else if (o instanceof Map<?, ?> m && m.get("cveId") != null) {
                    out.add(String.valueOf(m.get("cveId")).trim().toUpperCase(Locale.ROOT));
                } else if (o != null) {
                    String s = String.valueOf(o).trim().toUpperCase(Locale.ROOT);
                    if (s.startsWith("CVE-")) out.add(s);
                }
            }
        }
        Object cves = body.get("cveIds");
        if (cves instanceof List<?> list) {
            for (Object o : list) {
                if (o != null) out.add(String.valueOf(o).trim().toUpperCase(Locale.ROOT));
            }
        }
        if (body.get("cveId") != null) {
            out.add(String.valueOf(body.get("cveId")).trim().toUpperCase(Locale.ROOT));
        }
        out.removeIf(s -> s == null || s.isBlank());
        return new ArrayList<>(out);
    }

    private static Instant parseInstant(Object raw) {
        if (raw == null) return null;
        String s = String.valueOf(raw).trim();
        if (s.isBlank() || "null".equalsIgnoreCase(s)) return null;
        try {
            return Instant.parse(s);
        } catch (Exception e) {
            return null;
        }
    }
}
