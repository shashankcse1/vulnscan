package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuvdAdvisoryEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EuvdAdvisoryRepository extends JpaRepository<EuvdAdvisoryEntity, UUID> {
    Optional<EuvdAdvisoryEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<EuvdAdvisoryEntity> findByRemoteId(String remoteId);
    List<EuvdAdvisoryEntity> findAllByOrderByVulnIdAsc();
    List<EuvdAdvisoryEntity> findByTenantIdOrderByVulnIdAsc(UUID tenantId);
    long countByFeedId(UUID feedId);
    long countBySource(String source);
}
