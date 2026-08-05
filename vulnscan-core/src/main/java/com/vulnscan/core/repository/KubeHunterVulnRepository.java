package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KubeHunterVulnEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KubeHunterVulnRepository extends JpaRepository<KubeHunterVulnEntity, UUID> {
    Optional<KubeHunterVulnEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<KubeHunterVulnEntity> findByRemoteId(String remoteId);
    List<KubeHunterVulnEntity> findAllByOrderByVidAsc();
    List<KubeHunterVulnEntity> findByTenantIdOrderByVidAsc(UUID tenantId);
    long countBySuiteId(UUID configId);
    long countBySource(String source);
}
