package com.vulnscan.core.repository;

import com.vulnscan.core.entity.NucleiCloudTemplateEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface NucleiCloudTemplateRepository extends JpaRepository<NucleiCloudTemplateEntity, UUID> {
    Optional<NucleiCloudTemplateEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<NucleiCloudTemplateEntity> findByRemoteId(String remoteId);
    List<NucleiCloudTemplateEntity> findAllByOrderByNameAsc();
    List<NucleiCloudTemplateEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    List<NucleiCloudTemplateEntity> findByCloudTemplatesetIdOrderByNameAsc(UUID cloudTemplatesetId);
    long countBySource(String source);
}
