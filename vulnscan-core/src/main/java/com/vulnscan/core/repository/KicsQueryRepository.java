package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KicsQueryEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KicsQueryRepository extends JpaRepository<KicsQueryEntity, UUID> {
    Optional<KicsQueryEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<KicsQueryEntity> findByRemoteId(String remoteId);
    List<KicsQueryEntity> findAllByOrderByQueryIdAsc();
    List<KicsQueryEntity> findByTenantIdOrderByQueryIdAsc(UUID tenantId);
    long countByPackId(UUID packId);
    long countBySource(String source);
}
