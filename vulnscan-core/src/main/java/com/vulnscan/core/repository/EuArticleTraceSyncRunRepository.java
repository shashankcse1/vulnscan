package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuArticleTraceSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuArticleTraceSyncRunRepository extends JpaRepository<EuArticleTraceSyncRunEntity, UUID> {
    List<EuArticleTraceSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuArticleTraceSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
