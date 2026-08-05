package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuReferenceAcceptanceRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuReferenceAcceptanceRunRepository extends JpaRepository<EuReferenceAcceptanceRunEntity, UUID> {
    List<EuReferenceAcceptanceRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuReferenceAcceptanceRunEntity> findAllByOrderByCreatedAtDesc();
}
