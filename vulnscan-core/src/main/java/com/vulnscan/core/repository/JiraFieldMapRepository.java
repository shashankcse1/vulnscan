package com.vulnscan.core.repository;

import com.vulnscan.core.entity.JiraFieldMapEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface JiraFieldMapRepository extends JpaRepository<JiraFieldMapEntity, UUID> {
    List<JiraFieldMapEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<JiraFieldMapEntity> findByTenantIdIsNullOrderByCreatedAtDesc();
    List<JiraFieldMapEntity> findByEnabledTrueOrderByCreatedAtDesc();
    List<JiraFieldMapEntity> findByProviderAndEnabledTrueOrderByCreatedAtDesc(String provider);
}
