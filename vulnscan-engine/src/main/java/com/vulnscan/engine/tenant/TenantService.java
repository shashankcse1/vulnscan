package com.vulnscan.engine.tenant;

import com.vulnscan.core.domain.Role;
import com.vulnscan.core.entity.TenantEntity;
import com.vulnscan.core.entity.TenantMembershipEntity;
import com.vulnscan.core.entity.TenantUsageEventEntity;
import com.vulnscan.core.repository.TenantMembershipRepository;
import com.vulnscan.core.repository.TenantRepository;
import com.vulnscan.core.repository.TenantUsageEventRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class TenantService {
    private final TenantRepository tenantRepository;
    private final TenantMembershipRepository membershipRepository;
    private final TenantUsageEventRepository usageEventRepository;

    public TenantService(TenantRepository tenantRepository,
                         TenantMembershipRepository membershipRepository,
                         TenantUsageEventRepository usageEventRepository) {
        this.tenantRepository = tenantRepository;
        this.membershipRepository = membershipRepository;
        this.usageEventRepository = usageEventRepository;
    }

    @Transactional
    public TenantEntity create(String slug, String name) {
        return create(slug, name, 1000);
    }

    @Transactional
    public TenantEntity create(String slug, String name, int scanQuota) {
        tenantRepository.findBySlug(slug).ifPresent(t -> {
            throw new IllegalArgumentException("Tenant slug already exists");
        });
        TenantEntity t = new TenantEntity();
        t.setId(UUID.randomUUID());
        t.setSlug(slug);
        t.setName(name);
        t.setCreatedAt(Instant.now());
        t.setScanQuota(scanQuota <= 0 ? 1000 : scanQuota);
        t.setScanCount(0);
        t.setMeterPeriodStart(Instant.now());
        return tenantRepository.save(t);
    }

    public List<TenantEntity> list() {
        return tenantRepository.findAll();
    }

    @Transactional
    public TenantMembershipEntity addMember(UUID tenantId, String subject, Role role) {
        if (tenantRepository.findById(tenantId).isEmpty()) {
            throw new IllegalArgumentException("Tenant not found");
        }
        TenantMembershipEntity m = membershipRepository.findByTenantIdAndSubject(tenantId, subject)
                .orElseGet(TenantMembershipEntity::new);
        if (m.getId() == null) m.setId(UUID.randomUUID());
        m.setTenantId(tenantId);
        m.setSubject(subject);
        m.setRole(role == null ? Role.ANALYST : role);
        return membershipRepository.save(m);
    }

    public List<TenantMembershipEntity> listMembers(UUID tenantId) {
        if (tenantRepository.findById(tenantId).isEmpty()) {
            throw new IllegalArgumentException("Tenant not found");
        }
        return membershipRepository.findByTenantIdOrderBySubjectAsc(tenantId);
    }

    public Role resolveRole(UUID tenantId, String subject) {
        if (tenantId == null || subject == null) return Role.VIEWER;
        return membershipRepository.findByTenantIdAndSubject(tenantId, subject)
                .map(TenantMembershipEntity::getRole)
                .orElse(Role.VIEWER);
    }

    public boolean exists(UUID tenantId) {
        return tenantId != null && tenantRepository.findById(tenantId).isPresent();
    }

    public boolean isMember(UUID tenantId, String subject) {
        if (tenantId == null || subject == null || subject.isBlank()) return false;
        return membershipRepository.findByTenantIdAndSubject(tenantId, subject).isPresent();
    }

    @Transactional
    public void recordScan(UUID tenantId, String detail) {
        if (tenantId == null) return;
        TenantEntity t = tenantRepository.findById(tenantId)
                .orElseThrow(() -> new IllegalArgumentException("Tenant not found"));
        if (t.getScanCount() >= t.getScanQuota()) {
            throw new IllegalStateException("QUOTA_EXCEEDED: tenant scan quota exceeded (" + t.getScanQuota() + ")");
        }
        t.setScanCount(t.getScanCount() + 1);
        tenantRepository.save(t);
        TenantUsageEventEntity e = new TenantUsageEventEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setEventType("SCAN");
        e.setCreatedAt(Instant.now());
        e.setDetail(detail == null ? "" : detail.substring(0, Math.min(detail.length(), 500)));
        usageEventRepository.save(e);
    }

    @Transactional
    public TenantEntity setQuota(UUID tenantId, int quota) {
        TenantEntity t = tenantRepository.findById(tenantId)
                .orElseThrow(() -> new IllegalArgumentException("Tenant not found"));
        t.setScanQuota(quota);
        return tenantRepository.save(t);
    }

    public Map<String, Object> usage(UUID tenantId) {
        TenantEntity t = tenantRepository.findById(tenantId)
                .orElseThrow(() -> new IllegalArgumentException("Tenant not found"));
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("tenantId", t.getId().toString());
        m.put("slug", t.getSlug());
        m.put("scanCount", t.getScanCount());
        m.put("scanQuota", t.getScanQuota());
        m.put("remaining", Math.max(0, t.getScanQuota() - t.getScanCount()));
        m.put("meterPeriodStart", t.getMeterPeriodStart());
        m.put("recentEvents", usageEventRepository.findTop50ByTenantIdOrderByCreatedAtDesc(tenantId).size());
        return m;
    }
}
