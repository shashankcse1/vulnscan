package com.vulnscan.core.repository;

import com.vulnscan.core.entity.FaradayWorkspaceEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface FaradayWorkspaceRepository extends JpaRepository<FaradayWorkspaceEntity, UUID> {
    Optional<FaradayWorkspaceEntity> findByTenantIdAndFaradayWorkspaceId(UUID tenantId, String faradayWorkspaceId);
    Optional<FaradayWorkspaceEntity> findByFaradayWorkspaceId(String faradayWorkspaceId);
    List<FaradayWorkspaceEntity> findAllByOrderByNameAsc();
    List<FaradayWorkspaceEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countByApplicationIdIsNotNull();
    long countBySource(String source);
}
