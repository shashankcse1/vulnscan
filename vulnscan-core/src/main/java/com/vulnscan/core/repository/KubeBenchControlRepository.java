package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KubeBenchControlEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KubeBenchControlRepository extends JpaRepository<KubeBenchControlEntity, UUID> {
    Optional<KubeBenchControlEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<KubeBenchControlEntity> findByRemoteId(String remoteId);
    List<KubeBenchControlEntity> findAllByOrderByControlIdAsc();
    List<KubeBenchControlEntity> findByTenantIdOrderByControlIdAsc(UUID tenantId);
    long countByBenchmarkId(UUID configId);
    long countBySource(String source);
}
