package com.vulnscan.engine.sla;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.SlaPolicyEntity;
import com.vulnscan.core.repository.SlaPolicyRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 40 — tenant SLA policy CRUD (overrides classpath finding-sla.yaml).
 */
@Service
public class SlaPolicyService {

    private final SlaPolicyRepository repository;
    private final FindingSlaService findingSlaService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public SlaPolicyService(SlaPolicyRepository repository,
                            FindingSlaService findingSlaService,
                            AuditService auditService) {
        this.repository = repository;
        this.findingSlaService = findingSlaService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> get(UUID tenantId) {
        SlaPolicyEntity e = resolve(tenantId);
        if (e.getId() == null) {
            Map<String, Object> fallback = findingSlaService.classpathPolicyView();
            fallback.put("source", "classpath");
            fallback.put("cue", "DefectDojo-style SLA — PUT /cnapp/sla/policy to override defaults");
            return fallback;
        }
        Map<String, Object> out = toView(e);
        out.put("source", "database");
        out.put("cue", "Tenant SLA policy override active");
        return out;
    }

    @Transactional
    @SuppressWarnings("unchecked")
    public Map<String, Object> put(Map<String, Object> body, UUID tenantId, String actor) {
        SlaPolicyEntity e = resolve(tenantId);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setTenantId(tenantId);
        }
        try {
            Object defaults = body == null ? null : body.get("defaults");
            Object accelerators = body == null ? null : body.get("accelerators");
            if (defaults == null && body != null) {
                // allow flat CRITICAL/HIGH keys
                Map<String, Object> flat = new LinkedHashMap<>();
                for (String k : new String[]{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}) {
                    if (body.get(k) != null) flat.put(k, body.get(k));
                }
                if (!flat.isEmpty()) defaults = flat;
            }
            if (defaults != null) e.setDefaultsJson(mapper.writeValueAsString(defaults));
            if (accelerators != null) e.setAcceleratorsJson(mapper.writeValueAsString(accelerators));
            if (e.getDefaultsJson() == null || e.getDefaultsJson().isBlank()) {
                e.setDefaultsJson("{\"CRITICAL\":7,\"HIGH\":30,\"MEDIUM\":90,\"LOW\":180,\"INFO\":365}");
            }
        } catch (Exception ex) {
            throw new IllegalArgumentException("Invalid SLA policy JSON: " + ex.getMessage());
        }
        e.setUpdatedAt(Instant.now());
        e.setUpdatedBy(actor);
        repository.save(e);
        findingSlaService.reloadOverride(e);
        auditService.record("SLA_POLICY", actor, "SlaPolicy", e.getId().toString(), "updated", tenantId);
        Map<String, Object> out = toView(e);
        out.put("source", "database");
        out.put("cue", "SLA policy saved — dashboard uses override");
        return out;
    }

    private SlaPolicyEntity resolve(UUID tenantId) {
        if (tenantId != null) {
            var opt = repository.findFirstByTenantId(tenantId);
            if (opt.isPresent()) return opt.get();
        }
        return repository.findFirstByTenantIdIsNull().orElseGet(SlaPolicyEntity::new);
    }

    private Map<String, Object> toView(SlaPolicyEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (e.getId() != null) m.put("id", e.getId().toString());
        m.put("defaults", parse(e.getDefaultsJson()));
        m.put("accelerators", parse(e.getAcceleratorsJson()));
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        m.put("updatedBy", e.getUpdatedBy());
        return m;
    }

    @SuppressWarnings("unchecked")
    private Object parse(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return mapper.readValue(json, Map.class);
        } catch (Exception e) {
            return Map.of();
        }
    }
}
