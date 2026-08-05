package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuControlEvidenceBindingEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EuControlEvidenceBindingRepository extends JpaRepository<EuControlEvidenceBindingEntity, UUID> {
    List<EuControlEvidenceBindingEntity> findByControlIdOrderByCreatedAtDesc(UUID controlId);
    List<EuControlEvidenceBindingEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuControlEvidenceBindingEntity> findAllByOrderByCreatedAtDesc();
    Optional<EuControlEvidenceBindingEntity> findByControlIdAndArtifactType(UUID controlId, String artifactType);
}
