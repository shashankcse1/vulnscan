package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OsqueryPackEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface OsqueryPackRepository extends JpaRepository<OsqueryPackEntity, UUID> {
    Optional<OsqueryPackEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<OsqueryPackEntity> findByRemoteId(String remoteId);
    List<OsqueryPackEntity> findAllByOrderByNameAsc();
    List<OsqueryPackEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
