package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DockleBenchmarkEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface DockleBenchmarkRepository extends JpaRepository<DockleBenchmarkEntity, UUID> {
    Optional<DockleBenchmarkEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<DockleBenchmarkEntity> findByRemoteId(String remoteId);
    List<DockleBenchmarkEntity> findAllByOrderByNameAsc();
    List<DockleBenchmarkEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
