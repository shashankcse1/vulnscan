package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OsvQueryCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface OsvQueryCacheRepository extends JpaRepository<OsvQueryCacheEntity, UUID> {
    Optional<OsvQueryCacheEntity> findByTenantIdAndCacheKey(UUID tenantId, String cacheKey);
    Optional<OsvQueryCacheEntity> findByCacheKey(String cacheKey);
    List<OsvQueryCacheEntity> findAllByOrderByUpdatedAtDescQueriedAtDesc();
    List<OsvQueryCacheEntity> findByExpiresAtBefore(Instant instant);
    long countByExpiresAtAfter(Instant instant);
    long countByVulnCountGreaterThan(int count);
}
