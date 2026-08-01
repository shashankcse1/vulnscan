package com.vulnscan.core.repository;

import com.vulnscan.core.entity.RemediationCampaignEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface RemediationCampaignRepository extends JpaRepository<RemediationCampaignEntity, UUID> {
    List<RemediationCampaignEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<RemediationCampaignEntity> findTop50ByOrderByCreatedAtDesc();
    List<RemediationCampaignEntity> findByStatusOrderByCreatedAtDesc(String status);
    List<RemediationCampaignEntity> findByApplicationIdOrderByCreatedAtDesc(UUID applicationId);
}
