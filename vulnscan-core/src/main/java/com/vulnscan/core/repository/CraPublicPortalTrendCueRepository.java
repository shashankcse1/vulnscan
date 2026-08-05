package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraPublicPortalTrendCueEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraPublicPortalTrendCueRepository extends JpaRepository<CraPublicPortalTrendCueEntity, UUID> {
    List<CraPublicPortalTrendCueEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<CraPublicPortalTrendCueEntity> findAllByOrderByCreatedAtDesc();
}
