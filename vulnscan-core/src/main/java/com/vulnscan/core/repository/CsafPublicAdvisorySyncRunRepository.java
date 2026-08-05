package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CsafPublicAdvisorySyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CsafPublicAdvisorySyncRunRepository extends JpaRepository<CsafPublicAdvisorySyncRunEntity, UUID> {
    List<CsafPublicAdvisorySyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<CsafPublicAdvisorySyncRunEntity> findAllByOrderByCreatedAtDesc();
}
