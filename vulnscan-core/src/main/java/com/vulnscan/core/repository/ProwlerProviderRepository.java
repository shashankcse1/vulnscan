package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ProwlerProviderEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ProwlerProviderRepository extends JpaRepository<ProwlerProviderEntity, UUID> {
    Optional<ProwlerProviderEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<ProwlerProviderEntity> findByRemoteId(String remoteId);
    List<ProwlerProviderEntity> findAllByOrderByNameAsc();
    List<ProwlerProviderEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
