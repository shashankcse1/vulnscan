package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AsmRetentionPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface AsmRetentionPolicyRepository extends JpaRepository<AsmRetentionPolicyEntity, UUID> {
    Optional<AsmRetentionPolicyEntity> findByTenantId(UUID tenantId);
    Optional<AsmRetentionPolicyEntity> findFirstByTenantIdIsNullOrderByCreatedAtAsc();
}
