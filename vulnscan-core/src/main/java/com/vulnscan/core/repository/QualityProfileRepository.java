package com.vulnscan.core.repository;

import com.vulnscan.core.entity.QualityProfileEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface QualityProfileRepository extends JpaRepository<QualityProfileEntity, UUID> {
    List<QualityProfileEntity> findByTenantIdOrTenantIdIsNullOrderByLanguageAscNameAsc(UUID tenantId);
    List<QualityProfileEntity> findByLanguageIgnoreCaseAndEnabledTrueOrderByNameAsc(String language);
    Optional<QualityProfileEntity> findByBundledTrueAndLanguageIgnoreCaseAndNameIgnoreCase(String language, String name);
    Optional<QualityProfileEntity> findByExternalId(String externalId);
    Optional<QualityProfileEntity> findByTenantIdAndExternalId(UUID tenantId, String externalId);
    long countByBundledTrue();
}
