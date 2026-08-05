package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraPublicDossierExcerptSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraPublicDossierExcerptSyncRunRepository
        extends JpaRepository<CraPublicDossierExcerptSyncRunEntity, UUID> {
    List<CraPublicDossierExcerptSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<CraPublicDossierExcerptSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
