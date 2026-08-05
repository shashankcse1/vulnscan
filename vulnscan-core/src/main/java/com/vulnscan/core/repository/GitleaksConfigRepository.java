package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GitleaksConfigEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface GitleaksConfigRepository extends JpaRepository<GitleaksConfigEntity, UUID> {
    Optional<GitleaksConfigEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<GitleaksConfigEntity> findByRemoteId(String remoteId);
    List<GitleaksConfigEntity> findAllByOrderByNameAsc();
    List<GitleaksConfigEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
