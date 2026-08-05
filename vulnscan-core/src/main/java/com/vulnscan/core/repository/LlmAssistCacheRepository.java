package com.vulnscan.core.repository;

import com.vulnscan.core.entity.LlmAssistCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface LlmAssistCacheRepository extends JpaRepository<LlmAssistCacheEntity, UUID> {
    Optional<LlmAssistCacheEntity> findByTenantIdAndFingerprint(UUID tenantId, String fingerprint);
    List<LlmAssistCacheEntity> findByTenantIdOrderByFetchedAtDesc(UUID tenantId);
    long countByTenantId(UUID tenantId);
}
