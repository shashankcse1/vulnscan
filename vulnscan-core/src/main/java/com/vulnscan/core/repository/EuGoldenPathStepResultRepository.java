package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuGoldenPathStepResultEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuGoldenPathStepResultRepository extends JpaRepository<EuGoldenPathStepResultEntity, UUID> {
    List<EuGoldenPathStepResultEntity> findByRunIdOrderByCreatedAtAsc(UUID runId);
    List<EuGoldenPathStepResultEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
