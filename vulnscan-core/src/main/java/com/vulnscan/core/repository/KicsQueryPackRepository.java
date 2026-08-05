package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KicsQueryPackEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KicsQueryPackRepository extends JpaRepository<KicsQueryPackEntity, UUID> {
    Optional<KicsQueryPackEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<KicsQueryPackEntity> findByRemoteId(String remoteId);
    List<KicsQueryPackEntity> findAllByOrderByNameAsc();
    List<KicsQueryPackEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
