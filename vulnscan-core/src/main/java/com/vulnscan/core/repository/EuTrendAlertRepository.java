package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuTrendAlertEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuTrendAlertRepository extends JpaRepository<EuTrendAlertEntity, UUID> {
    List<EuTrendAlertEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuTrendAlertEntity> findAllByOrderByCreatedAtDesc();
    List<EuTrendAlertEntity> findByTenantIdAndStatusOrderByCreatedAtDesc(UUID tenantId, String status);
}
