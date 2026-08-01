package com.vulnscan.core.repository;

import com.vulnscan.core.entity.JiraFieldCatalogEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface JiraFieldCatalogRepository extends JpaRepository<JiraFieldCatalogEntity, UUID> {
    Optional<JiraFieldCatalogEntity> findByTenantIdAndJiraFieldId(UUID tenantId, String jiraFieldId);
    Optional<JiraFieldCatalogEntity> findByJiraFieldId(String jiraFieldId);
    List<JiraFieldCatalogEntity> findAllByOrderByNameAsc();
    List<JiraFieldCatalogEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countByCustomTrue();
    long countByCustomFalse();
}
