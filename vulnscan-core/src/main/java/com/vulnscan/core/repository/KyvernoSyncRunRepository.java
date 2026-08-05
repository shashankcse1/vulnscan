package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KyvernoSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface KyvernoSyncRunRepository extends JpaRepository<KyvernoSyncRunEntity, UUID> {
    List<KyvernoSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<KyvernoSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
