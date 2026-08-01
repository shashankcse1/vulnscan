package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TenantMembershipEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TenantMembershipRepository extends JpaRepository<TenantMembershipEntity, UUID> {
    List<TenantMembershipEntity> findBySubject(String subject);
    List<TenantMembershipEntity> findByTenantIdOrderBySubjectAsc(UUID tenantId);
    Optional<TenantMembershipEntity> findByTenantIdAndSubject(UUID tenantId, String subject);
}
