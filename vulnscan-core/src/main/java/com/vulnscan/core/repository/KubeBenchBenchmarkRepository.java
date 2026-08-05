package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KubeBenchBenchmarkEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KubeBenchBenchmarkRepository extends JpaRepository<KubeBenchBenchmarkEntity, UUID> {
    Optional<KubeBenchBenchmarkEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<KubeBenchBenchmarkEntity> findByRemoteId(String remoteId);
    List<KubeBenchBenchmarkEntity> findAllByOrderByNameAsc();
    List<KubeBenchBenchmarkEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
