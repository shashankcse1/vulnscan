package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KubeHunterSuiteEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KubeHunterSuiteRepository extends JpaRepository<KubeHunterSuiteEntity, UUID> {
    Optional<KubeHunterSuiteEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<KubeHunterSuiteEntity> findByRemoteId(String remoteId);
    List<KubeHunterSuiteEntity> findAllByOrderByNameAsc();
    List<KubeHunterSuiteEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
