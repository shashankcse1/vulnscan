package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraSupportWatchDigestRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraSupportWatchDigestRunRepository extends JpaRepository<CraSupportWatchDigestRunEntity, UUID> {
    List<CraSupportWatchDigestRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<CraSupportWatchDigestRunEntity> findAllByOrderByCreatedAtDesc();
}
