package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SecretScanningPatternEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SecretScanningPatternRepository extends JpaRepository<SecretScanningPatternEntity, UUID> {
    Optional<SecretScanningPatternEntity> findByTenantIdAndGithubPatternId(UUID tenantId, String githubPatternId);
    Optional<SecretScanningPatternEntity> findByGithubPatternId(String githubPatternId);
    Optional<SecretScanningPatternEntity> findByTenantIdAndName(UUID tenantId, String name);
    Optional<SecretScanningPatternEntity> findByName(String name);
    List<SecretScanningPatternEntity> findAllByOrderByNameAsc();
    List<SecretScanningPatternEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    List<SecretScanningPatternEntity> findByEnabledTrue();
    long countByEnabledTrue();
    long countByPushProtectionEnabledTrue();
    long countBySource(String source);
}
