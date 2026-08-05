package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraPublicSbomEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CraPublicSbomRepository extends JpaRepository<CraPublicSbomEntity, UUID> {
    Optional<CraPublicSbomEntity> findByTenantIdAndProductRemoteId(UUID tenantId, String productRemoteId);
    Optional<CraPublicSbomEntity> findByProductRemoteId(String productRemoteId);
    List<CraPublicSbomEntity> findByTenantIdOrderByProductRemoteIdAsc(UUID tenantId);
    List<CraPublicSbomEntity> findAllByOrderByProductRemoteIdAsc();
    List<CraPublicSbomEntity> findByPublishedTrueOrderByProductRemoteIdAsc();
    List<CraPublicSbomEntity> findByTenantIdAndPublishedTrueOrderByProductRemoteIdAsc(UUID tenantId);
    long countByPublishedTrue();
}
