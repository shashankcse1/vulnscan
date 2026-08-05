package com.vulnscan.core.repository;

import com.vulnscan.core.entity.LlmAssistRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface LlmAssistRunRepository extends JpaRepository<LlmAssistRunEntity, UUID> {
    List<LlmAssistRunEntity> findAllByOrderByCreatedAtDesc();
    List<LlmAssistRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    long countByProvider(String provider);
    long countByTenantIdAndProvider(UUID tenantId, String provider);
    long countByAcceptedTrue();
    long countByTenantIdAndAcceptedTrue(UUID tenantId);
}
