package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ThreatIntelFeedEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ThreatIntelFeedRepository extends JpaRepository<ThreatIntelFeedEntity, UUID> {
    Optional<ThreatIntelFeedEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<ThreatIntelFeedEntity> findByRemoteId(String remoteId);
    List<ThreatIntelFeedEntity> findAllByOrderByNameAsc();
    List<ThreatIntelFeedEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
