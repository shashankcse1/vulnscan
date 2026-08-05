package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SemgrepAppProjectEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SemgrepAppProjectRepository extends JpaRepository<SemgrepAppProjectEntity, UUID> {
    Optional<SemgrepAppProjectEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<SemgrepAppProjectEntity> findByRemoteId(String remoteId);
    List<SemgrepAppProjectEntity> findAllByOrderByNameAsc();
    List<SemgrepAppProjectEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countByApplicationIdIsNotNull();
    long countBySource(String source);
}
