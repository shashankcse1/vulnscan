package com.vulnscan.core.repository;

import com.vulnscan.core.entity.MsspCustomerEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface MsspCustomerRepository extends JpaRepository<MsspCustomerEntity, UUID> {
    Optional<MsspCustomerEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    List<MsspCustomerEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    List<MsspCustomerEntity> findAllByOrderByNameAsc();
    long countByTenantIdAndStatus(UUID tenantId, String status);
}
