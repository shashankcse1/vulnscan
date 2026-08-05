package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraPublicDocEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CraPublicDocRepository extends JpaRepository<CraPublicDocEntity, UUID> {
    Optional<CraPublicDocEntity> findByTenantIdAndProductRemoteId(UUID tenantId, String productRemoteId);
    Optional<CraPublicDocEntity> findByProductRemoteId(String productRemoteId);
    List<CraPublicDocEntity> findByTenantIdOrderByProductRemoteIdAsc(UUID tenantId);
    List<CraPublicDocEntity> findAllByOrderByProductRemoteIdAsc();
    List<CraPublicDocEntity> findByPublishedTrueOrderByProductRemoteIdAsc();
    List<CraPublicDocEntity> findByTenantIdAndPublishedTrueOrderByProductRemoteIdAsc(UUID tenantId);
}
