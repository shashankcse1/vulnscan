package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraPublicRiskClassEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CraPublicRiskClassRepository extends JpaRepository<CraPublicRiskClassEntity, UUID> {
    Optional<CraPublicRiskClassEntity> findByTenantIdAndProductRemoteId(UUID tenantId, String productRemoteId);
    Optional<CraPublicRiskClassEntity> findByProductRemoteId(String productRemoteId);
    List<CraPublicRiskClassEntity> findByTenantIdOrderByProductRemoteIdAsc(UUID tenantId);
    List<CraPublicRiskClassEntity> findAllByOrderByProductRemoteIdAsc();
    List<CraPublicRiskClassEntity> findByPublishedTrueOrderByProductRemoteIdAsc();
    List<CraPublicRiskClassEntity> findByTenantIdAndPublishedTrueOrderByProductRemoteIdAsc(UUID tenantId);
}
