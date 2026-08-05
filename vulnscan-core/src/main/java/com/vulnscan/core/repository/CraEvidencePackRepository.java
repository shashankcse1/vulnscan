package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraEvidencePackEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraEvidencePackRepository extends JpaRepository<CraEvidencePackEntity, UUID> {
    List<CraEvidencePackEntity> findAllByOrderByGeneratedAtDescCreatedAtDesc();
    List<CraEvidencePackEntity> findByTenantIdOrderByGeneratedAtDescCreatedAtDesc(UUID tenantId);
    List<CraEvidencePackEntity> findByProductIdOrderByGeneratedAtDesc(UUID productId);
    long countByStatus(String status);
}
