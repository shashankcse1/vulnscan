package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SonarQgRefBindingEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SonarQgRefBindingRepository extends JpaRepository<SonarQgRefBindingEntity, UUID> {
    List<SonarQgRefBindingEntity> findAllByOrderByRefTypeAscRefNameAsc();
    List<SonarQgRefBindingEntity> findByTenantIdOrderByRefTypeAscRefNameAsc(UUID tenantId);
    List<SonarQgRefBindingEntity> findByCatalogIdOrderByRefTypeAscRefNameAsc(UUID catalogId);
    Optional<SonarQgRefBindingEntity> findByTenantIdAndCatalogIdAndSonarProjectKeyAndRefTypeAndRefName(
            UUID tenantId, UUID catalogId, String sonarProjectKey, String refType, String refName);
    long countByRefType(String refType);
    long countByEnabledTrue();
}
