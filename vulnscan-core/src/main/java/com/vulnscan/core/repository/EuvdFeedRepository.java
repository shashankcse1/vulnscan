package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuvdFeedEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EuvdFeedRepository extends JpaRepository<EuvdFeedEntity, UUID> {
    Optional<EuvdFeedEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<EuvdFeedEntity> findByRemoteId(String remoteId);
    List<EuvdFeedEntity> findAllByOrderByNameAsc();
    List<EuvdFeedEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
