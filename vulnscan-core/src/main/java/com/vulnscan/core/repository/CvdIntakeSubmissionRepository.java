package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CvdIntakeSubmissionEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CvdIntakeSubmissionRepository extends JpaRepository<CvdIntakeSubmissionEntity, UUID> {
    Optional<CvdIntakeSubmissionEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<CvdIntakeSubmissionEntity> findByRemoteId(String remoteId);
    List<CvdIntakeSubmissionEntity> findAllByOrderByCreatedAtDesc();
    List<CvdIntakeSubmissionEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    long countByTenantIdAndStatus(UUID tenantId, String status);
}
