package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuSlaBoardAlertEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuSlaBoardAlertRepository extends JpaRepository<EuSlaBoardAlertEntity, UUID> {
    List<EuSlaBoardAlertEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuSlaBoardAlertEntity> findAllByOrderByCreatedAtDesc();
    List<EuSlaBoardAlertEntity> findByTenantIdAndStatusOrderByCreatedAtDesc(UUID tenantId, String status);
}
