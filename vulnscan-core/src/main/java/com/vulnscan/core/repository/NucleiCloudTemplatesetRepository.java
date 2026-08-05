package com.vulnscan.core.repository;

import com.vulnscan.core.entity.NucleiCloudTemplatesetEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface NucleiCloudTemplatesetRepository extends JpaRepository<NucleiCloudTemplatesetEntity, UUID> {
    Optional<NucleiCloudTemplatesetEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<NucleiCloudTemplatesetEntity> findByRemoteId(String remoteId);
    List<NucleiCloudTemplatesetEntity> findAllByOrderByNameAsc();
    List<NucleiCloudTemplatesetEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countByApplicationIdIsNotNull();
    long countByLocalTemplatesetIdIsNotNull();
    long countBySource(String source);
}
