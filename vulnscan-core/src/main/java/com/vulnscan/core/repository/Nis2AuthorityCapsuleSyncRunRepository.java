package com.vulnscan.core.repository;

import com.vulnscan.core.entity.Nis2AuthorityCapsuleSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface Nis2AuthorityCapsuleSyncRunRepository extends JpaRepository<Nis2AuthorityCapsuleSyncRunEntity, UUID> {
    List<Nis2AuthorityCapsuleSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<Nis2AuthorityCapsuleSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
