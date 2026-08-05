package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OpaDecisionRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface OpaDecisionRunRepository extends JpaRepository<OpaDecisionRunEntity, UUID> {
    List<OpaDecisionRunEntity> findAllByOrderByCreatedAtDesc();
    List<OpaDecisionRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<OpaDecisionRunEntity> findByApplicationIdOrderByCreatedAtDesc(UUID applicationId);
    long countByPassedTrue();
    long countByPassedFalse();
}
