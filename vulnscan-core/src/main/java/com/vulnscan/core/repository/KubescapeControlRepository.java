package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KubescapeControlEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KubescapeControlRepository extends JpaRepository<KubescapeControlEntity, UUID> {
    Optional<KubescapeControlEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<KubescapeControlEntity> findByRemoteId(String remoteId);
    Optional<KubescapeControlEntity> findByControlIdAndTenantId(String controlId, UUID tenantId);
    List<KubescapeControlEntity> findAllByOrderByControlIdAsc();
    List<KubescapeControlEntity> findByTenantIdOrderByControlIdAsc(UUID tenantId);
    long countByFrameworkId(UUID frameworkId);
    long countBySource(String source);
}
