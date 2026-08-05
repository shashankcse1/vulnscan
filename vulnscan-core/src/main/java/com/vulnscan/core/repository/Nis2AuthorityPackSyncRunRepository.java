package com.vulnscan.core.repository;

import com.vulnscan.core.entity.Nis2AuthorityPackSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface Nis2AuthorityPackSyncRunRepository extends JpaRepository<Nis2AuthorityPackSyncRunEntity, UUID> {
    List<Nis2AuthorityPackSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<Nis2AuthorityPackSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
