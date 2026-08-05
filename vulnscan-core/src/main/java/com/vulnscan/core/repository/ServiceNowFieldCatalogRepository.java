package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ServiceNowFieldCatalogEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ServiceNowFieldCatalogRepository extends JpaRepository<ServiceNowFieldCatalogEntity, UUID> {
    Optional<ServiceNowFieldCatalogEntity> findByTenantIdAndTableNameAndFieldName(
            UUID tenantId, String tableName, String fieldName);
    Optional<ServiceNowFieldCatalogEntity> findByTableNameAndFieldName(String tableName, String fieldName);
    List<ServiceNowFieldCatalogEntity> findAllByOrderByNameAsc();
    List<ServiceNowFieldCatalogEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countByCustomTrue();
    long countByCustomFalse();
}
