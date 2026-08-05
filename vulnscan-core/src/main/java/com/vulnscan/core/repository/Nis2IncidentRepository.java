package com.vulnscan.core.repository;

import com.vulnscan.core.entity.Nis2IncidentEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface Nis2IncidentRepository extends JpaRepository<Nis2IncidentEntity, UUID> {
    Optional<Nis2IncidentEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<Nis2IncidentEntity> findByRemoteId(String remoteId);
    List<Nis2IncidentEntity> findAllByOrderByCreatedAtDesc();
    List<Nis2IncidentEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
