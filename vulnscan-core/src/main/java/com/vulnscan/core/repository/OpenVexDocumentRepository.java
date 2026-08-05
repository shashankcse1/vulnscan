package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OpenVexDocumentEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface OpenVexDocumentRepository extends JpaRepository<OpenVexDocumentEntity, UUID> {
    Optional<OpenVexDocumentEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<OpenVexDocumentEntity> findByRemoteId(String remoteId);
    List<OpenVexDocumentEntity> findAllByOrderByNameAsc();
    List<OpenVexDocumentEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
