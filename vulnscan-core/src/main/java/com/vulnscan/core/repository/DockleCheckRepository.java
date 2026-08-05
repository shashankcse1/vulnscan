package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DockleCheckEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface DockleCheckRepository extends JpaRepository<DockleCheckEntity, UUID> {
    Optional<DockleCheckEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<DockleCheckEntity> findByRemoteId(String remoteId);
    List<DockleCheckEntity> findAllByOrderByCheckIdAsc();
    List<DockleCheckEntity> findByTenantIdOrderByCheckIdAsc(UUID tenantId);
    long countByBenchmarkId(UUID benchmarkId);
    long countBySource(String source);
}
