package com.vulnscan.core.repository;

import com.vulnscan.core.entity.Nis2AuthorityPackEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface Nis2AuthorityPackRepository extends JpaRepository<Nis2AuthorityPackEntity, UUID> {
    Optional<Nis2AuthorityPackEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<Nis2AuthorityPackEntity> findByRemoteId(String remoteId);
    List<Nis2AuthorityPackEntity> findAllByOrderByCreatedAtDesc();
    List<Nis2AuthorityPackEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<Nis2AuthorityPackEntity> findByIncidentIdOrderByCreatedAtDesc(UUID incidentId);
    long countByStatus(String status);
}
