package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraPublicPortalConfigEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CraPublicPortalConfigRepository extends JpaRepository<CraPublicPortalConfigEntity, UUID> {
    Optional<CraPublicPortalConfigEntity> findByTenantId(UUID tenantId);
    List<CraPublicPortalConfigEntity> findAllByOrderByUpdatedAtDesc();
}
