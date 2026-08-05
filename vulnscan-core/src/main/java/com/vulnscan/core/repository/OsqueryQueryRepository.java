package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OsqueryQueryEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface OsqueryQueryRepository extends JpaRepository<OsqueryQueryEntity, UUID> {
    Optional<OsqueryQueryEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<OsqueryQueryEntity> findByRemoteId(String remoteId);
    List<OsqueryQueryEntity> findAllByOrderByQueryNameAsc();
    List<OsqueryQueryEntity> findByTenantIdOrderByQueryNameAsc(UUID tenantId);
    long countByPackId(UUID configId);
    long countBySource(String source);
}
