package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ZapAfContextEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ZapAfContextRepository extends JpaRepository<ZapAfContextEntity, UUID> {
    Optional<ZapAfContextEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<ZapAfContextEntity> findByRemoteId(String remoteId);
    List<ZapAfContextEntity> findAllByOrderByNameAsc();
    List<ZapAfContextEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    List<ZapAfContextEntity> findByPlanIdOrderByNameAsc(UUID planId);
    long countBySource(String source);
}
