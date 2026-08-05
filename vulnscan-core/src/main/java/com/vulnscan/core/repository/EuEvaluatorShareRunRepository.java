package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuEvaluatorShareRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuEvaluatorShareRunRepository extends JpaRepository<EuEvaluatorShareRunEntity, UUID> {
    List<EuEvaluatorShareRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuEvaluatorShareRunEntity> findAllByOrderByCreatedAtDesc();
}
