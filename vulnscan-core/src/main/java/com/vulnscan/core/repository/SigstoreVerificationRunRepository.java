package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SigstoreVerificationRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SigstoreVerificationRunRepository extends JpaRepository<SigstoreVerificationRunEntity, UUID> {
    List<SigstoreVerificationRunEntity> findAllByOrderByCreatedAtDesc();
    List<SigstoreVerificationRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<SigstoreVerificationRunEntity> findByApplicationIdOrderByCreatedAtDesc(UUID applicationId);
    List<SigstoreVerificationRunEntity> findByCatalogIdOrderByCreatedAtDesc(UUID catalogId);
}
