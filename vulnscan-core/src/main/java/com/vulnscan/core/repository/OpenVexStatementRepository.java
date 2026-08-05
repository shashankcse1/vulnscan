package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OpenVexStatementEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface OpenVexStatementRepository extends JpaRepository<OpenVexStatementEntity, UUID> {
    Optional<OpenVexStatementEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<OpenVexStatementEntity> findByRemoteId(String remoteId);
    List<OpenVexStatementEntity> findAllByOrderBySyncedAtDescCreatedAtDesc();
    List<OpenVexStatementEntity> findByTenantIdOrderBySyncedAtDescCreatedAtDesc(UUID tenantId);
    List<OpenVexStatementEntity> findByDocumentIdOrderByVulnerabilityAsc(UUID documentId);
    long countByDocumentId(UUID documentId);
    long countBySource(String source);
}
