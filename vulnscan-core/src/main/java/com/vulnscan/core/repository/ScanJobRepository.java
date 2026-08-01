package com.vulnscan.core.repository;

import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.ScanJobEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface ScanJobRepository extends JpaRepository<ScanJobEntity, UUID> {
    List<ScanJobEntity> findByStatus(ScanStatus status);

    List<ScanJobEntity> findByTargetType(ScanTargetType targetType);

    List<ScanJobEntity> findByStatusAndTargetType(ScanStatus status, ScanTargetType targetType);

    List<ScanJobEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
