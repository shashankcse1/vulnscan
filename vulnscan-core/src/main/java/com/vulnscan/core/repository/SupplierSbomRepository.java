package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SupplierSbomEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SupplierSbomRepository extends JpaRepository<SupplierSbomEntity, UUID> {
    Optional<SupplierSbomEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<SupplierSbomEntity> findByRemoteId(String remoteId);
    List<SupplierSbomEntity> findAllByOrderByProductNameAsc();
    List<SupplierSbomEntity> findByTenantIdOrderByProductNameAsc(UUID tenantId);
    long countBySource(String source);
}
