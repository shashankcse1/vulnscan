package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SigstoreAttestationCatalogEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SigstoreAttestationCatalogRepository extends JpaRepository<SigstoreAttestationCatalogEntity, UUID> {
    Optional<SigstoreAttestationCatalogEntity> findByTenantIdAndName(UUID tenantId, String name);
    Optional<SigstoreAttestationCatalogEntity> findByName(String name);
    List<SigstoreAttestationCatalogEntity> findAllByOrderByNameAsc();
    List<SigstoreAttestationCatalogEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
    long countByApplicationIdIsNotNull();
}
