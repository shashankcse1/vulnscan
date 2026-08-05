package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraRiskClassEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CraRiskClassRepository extends JpaRepository<CraRiskClassEntity, UUID> {
    Optional<CraRiskClassEntity> findByTenantIdAndProductRemoteId(UUID tenantId, String productRemoteId);
    List<CraRiskClassEntity> findAllByOrderByProductRemoteIdAsc();
    List<CraRiskClassEntity> findByTenantIdOrderByProductRemoteIdAsc(UUID tenantId);
    long countByTenantIdAndStatus(UUID tenantId, String status);
    long countByTenantIdAndRiskClass(UUID tenantId, String riskClass);
}
