package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraPublicDossierExcerptEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CraPublicDossierExcerptRepository extends JpaRepository<CraPublicDossierExcerptEntity, UUID> {
    Optional<CraPublicDossierExcerptEntity> findByTenantIdAndProductRemoteIdAndSectionCode(
            UUID tenantId, String productRemoteId, String sectionCode);
    Optional<CraPublicDossierExcerptEntity> findByProductRemoteIdAndSectionCode(
            String productRemoteId, String sectionCode);
    List<CraPublicDossierExcerptEntity> findByTenantIdOrderByProductRemoteIdAscSectionCodeAsc(UUID tenantId);
    List<CraPublicDossierExcerptEntity> findAllByOrderByProductRemoteIdAscSectionCodeAsc();
    List<CraPublicDossierExcerptEntity> findByPublishedTrueOrderByProductRemoteIdAscSectionCodeAsc();
    List<CraPublicDossierExcerptEntity> findByTenantIdAndPublishedTrueOrderByProductRemoteIdAscSectionCodeAsc(UUID tenantId);
    List<CraPublicDossierExcerptEntity> findByTenantIdAndProductRemoteIdOrderBySectionCodeAsc(UUID tenantId, String productRemoteId);
    List<CraPublicDossierExcerptEntity> findByProductRemoteIdOrderBySectionCodeAsc(String productRemoteId);
    List<CraPublicDossierExcerptEntity> findByTenantIdAndProductRemoteIdAndPublishedTrueOrderBySectionCodeAsc(
            UUID tenantId, String productRemoteId);
    List<CraPublicDossierExcerptEntity> findByProductRemoteIdAndPublishedTrueOrderBySectionCodeAsc(String productRemoteId);
}
