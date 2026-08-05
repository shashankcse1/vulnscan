package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SsoGroupCatalogEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SsoGroupCatalogRepository extends JpaRepository<SsoGroupCatalogEntity, UUID> {
    Optional<SsoGroupCatalogEntity> findByTenantIdAndGroupKeyAndIssuer(UUID tenantId, String groupKey, String issuer);
    Optional<SsoGroupCatalogEntity> findByGroupKeyIgnoreCase(String groupKey);
    List<SsoGroupCatalogEntity> findByTenantIdOrderByGroupKeyAsc(UUID tenantId);
    List<SsoGroupCatalogEntity> findAllByOrderByGroupKeyAsc();
}
