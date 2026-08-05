package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraProductEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CraProductRepository extends JpaRepository<CraProductEntity, UUID> {
    Optional<CraProductEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<CraProductEntity> findByRemoteId(String remoteId);
    List<CraProductEntity> findAllByOrderByNameAsc();
    List<CraProductEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countByStatus(String status);
    long countBySource(String source);
    long countByApplicationIdIsNotNull();
}
