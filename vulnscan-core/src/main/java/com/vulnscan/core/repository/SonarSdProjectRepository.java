package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SonarSdProjectEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SonarSdProjectRepository extends JpaRepository<SonarSdProjectEntity, UUID> {
    Optional<SonarSdProjectEntity> findByTenantIdAndProjectKey(UUID tenantId, String projectKey);
    Optional<SonarSdProjectEntity> findByProjectKey(String projectKey);
    List<SonarSdProjectEntity> findAllByOrderByHotspotToReviewDescIssueOpenDescProjectKeyAsc();
    List<SonarSdProjectEntity> findByTenantIdOrderByHotspotToReviewDescIssueOpenDescProjectKeyAsc(UUID tenantId);
    long countByApplicationIdIsNotNull();
}
