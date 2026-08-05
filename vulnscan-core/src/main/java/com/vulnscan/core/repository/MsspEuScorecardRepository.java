package com.vulnscan.core.repository;

import com.vulnscan.core.entity.MsspEuScorecardEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface MsspEuScorecardRepository extends JpaRepository<MsspEuScorecardEntity, UUID> {
    List<MsspEuScorecardEntity> findAllByOrderByGeneratedAtDescCreatedAtDesc();
    List<MsspEuScorecardEntity> findByTenantIdOrderByGeneratedAtDescCreatedAtDesc(UUID tenantId);
    List<MsspEuScorecardEntity> findByCustomerIdOrderByGeneratedAtDesc(UUID customerId);
    Optional<MsspEuScorecardEntity> findFirstByCustomerIdOrderByGeneratedAtDesc(UUID customerId);
    long countByStatus(String status);
}
