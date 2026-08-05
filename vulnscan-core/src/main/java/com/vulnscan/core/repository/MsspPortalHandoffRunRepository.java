package com.vulnscan.core.repository;

import com.vulnscan.core.entity.MsspPortalHandoffRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface MsspPortalHandoffRunRepository extends JpaRepository<MsspPortalHandoffRunEntity, UUID> {
    List<MsspPortalHandoffRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<MsspPortalHandoffRunEntity> findAllByOrderByCreatedAtDesc();
    List<MsspPortalHandoffRunEntity> findByCustomerIdOrderByCreatedAtDesc(UUID customerId);
}
