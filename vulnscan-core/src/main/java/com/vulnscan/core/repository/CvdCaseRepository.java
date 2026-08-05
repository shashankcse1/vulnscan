package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CvdCaseEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CvdCaseRepository extends JpaRepository<CvdCaseEntity, UUID> {
    Optional<CvdCaseEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<CvdCaseEntity> findByRemoteId(String remoteId);
    List<CvdCaseEntity> findAllByOrderByReceivedAtDesc();
    List<CvdCaseEntity> findByTenantIdOrderByReceivedAtDesc(UUID tenantId);
    List<CvdCaseEntity> findByTenantIdAndStatusOrderByReceivedAtDesc(UUID tenantId, String status);
    long countByTenantIdAndStatus(UUID tenantId, String status);
    long countByStatus(String status);
}
