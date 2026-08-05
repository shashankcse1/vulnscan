package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TruffleHogDetectorEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TruffleHogDetectorRepository extends JpaRepository<TruffleHogDetectorEntity, UUID> {
    Optional<TruffleHogDetectorEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<TruffleHogDetectorEntity> findByRemoteId(String remoteId);
    List<TruffleHogDetectorEntity> findAllByOrderByDetectorIdAsc();
    List<TruffleHogDetectorEntity> findByTenantIdOrderByDetectorIdAsc(UUID tenantId);
    long countBySourceId(UUID configId);
    long countBySource(String source);
}
