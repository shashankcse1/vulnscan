package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ThreatIntelEntryEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ThreatIntelEntryRepository extends JpaRepository<ThreatIntelEntryEntity, UUID> {
    Optional<ThreatIntelEntryEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<ThreatIntelEntryEntity> findByRemoteId(String remoteId);
    List<ThreatIntelEntryEntity> findAllByOrderBySyncedAtDescCreatedAtDesc();
    List<ThreatIntelEntryEntity> findByTenantIdOrderBySyncedAtDescCreatedAtDesc(UUID tenantId);
    long countByFeedId(UUID feedId);
    long countByKevTrue();
    long countBySource(String source);
}
