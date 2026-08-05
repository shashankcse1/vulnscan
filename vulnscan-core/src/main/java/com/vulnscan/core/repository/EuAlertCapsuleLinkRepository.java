package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuAlertCapsuleLinkEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EuAlertCapsuleLinkRepository extends JpaRepository<EuAlertCapsuleLinkEntity, UUID> {
    List<EuAlertCapsuleLinkEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuAlertCapsuleLinkEntity> findAllByOrderByCreatedAtDesc();
    Optional<EuAlertCapsuleLinkEntity> findByTenantIdAndAlertId(UUID tenantId, UUID alertId);
    long countByTenantIdAndStatus(UUID tenantId, String status);
}
