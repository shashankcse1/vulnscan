package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DoraSupervisoryPackEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface DoraSupervisoryPackRepository extends JpaRepository<DoraSupervisoryPackEntity, UUID> {
    Optional<DoraSupervisoryPackEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<DoraSupervisoryPackEntity> findByRemoteId(String remoteId);
    List<DoraSupervisoryPackEntity> findAllByOrderByCreatedAtDesc();
    List<DoraSupervisoryPackEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<DoraSupervisoryPackEntity> findByPackTypeOrderByCreatedAtDesc(String packType);
    long countByStatus(String status);
}
