package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OsvFeedEcosystemEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface OsvFeedEcosystemRepository extends JpaRepository<OsvFeedEcosystemEntity, UUID> {
    Optional<OsvFeedEcosystemEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<OsvFeedEcosystemEntity> findByRemoteId(String remoteId);
    List<OsvFeedEcosystemEntity> findAllByOrderByNameAsc();
    List<OsvFeedEcosystemEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
