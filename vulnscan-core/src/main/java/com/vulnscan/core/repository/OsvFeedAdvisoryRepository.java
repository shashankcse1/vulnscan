package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OsvFeedAdvisoryEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface OsvFeedAdvisoryRepository extends JpaRepository<OsvFeedAdvisoryEntity, UUID> {
    Optional<OsvFeedAdvisoryEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<OsvFeedAdvisoryEntity> findByRemoteId(String remoteId);
    List<OsvFeedAdvisoryEntity> findAllByOrderBySyncedAtDescCreatedAtDesc();
    List<OsvFeedAdvisoryEntity> findByTenantIdOrderBySyncedAtDescCreatedAtDesc(UUID tenantId);
    long countByEcosystemId(UUID ecosystemId);
    long countBySource(String source);
}
