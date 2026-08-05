package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ProwlerCheckEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ProwlerCheckRepository extends JpaRepository<ProwlerCheckEntity, UUID> {
    Optional<ProwlerCheckEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<ProwlerCheckEntity> findByRemoteId(String remoteId);
    List<ProwlerCheckEntity> findAllByOrderByCheckIdAsc();
    List<ProwlerCheckEntity> findByTenantIdOrderByCheckIdAsc(UUID tenantId);
    long countByProviderId(UUID configId);
    long countBySource(String source);
}
