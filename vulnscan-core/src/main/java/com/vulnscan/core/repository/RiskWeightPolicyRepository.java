package com.vulnscan.core.repository;

import com.vulnscan.core.entity.RiskWeightPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface RiskWeightPolicyRepository extends JpaRepository<RiskWeightPolicyEntity, UUID> {
    Optional<RiskWeightPolicyEntity> findFirstByTenantIdOrderByUpdatedAtDesc(UUID tenantId);
    Optional<RiskWeightPolicyEntity> findFirstByTenantIdIsNullOrderByUpdatedAtDesc();
}
