package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CsafPublicAdvisoryEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CsafPublicAdvisoryRepository extends JpaRepository<CsafPublicAdvisoryEntity, UUID> {
    Optional<CsafPublicAdvisoryEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<CsafPublicAdvisoryEntity> findByRemoteId(String remoteId);
    List<CsafPublicAdvisoryEntity> findByTenantIdOrderByRemoteIdAsc(UUID tenantId);
    List<CsafPublicAdvisoryEntity> findAllByOrderByRemoteIdAsc();
    List<CsafPublicAdvisoryEntity> findByPublishedTrueOrderByRemoteIdAsc();
    List<CsafPublicAdvisoryEntity> findByTenantIdAndPublishedTrueOrderByRemoteIdAsc(UUID tenantId);
}
