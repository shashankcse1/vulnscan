package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraSupportWatchEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CraSupportWatchRepository extends JpaRepository<CraSupportWatchEntity, UUID> {
    List<CraSupportWatchEntity> findAllByOrderByCreatedAtDesc();
    List<CraSupportWatchEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<CraSupportWatchEntity> findByTenantIdAndWatchStatusOrderByCreatedAtDesc(UUID tenantId, String watchStatus);
    Optional<CraSupportWatchEntity> findByTenantIdAndProductRemoteIdAndWatchStatus(UUID tenantId,
                                                                                    String productRemoteId,
                                                                                    String watchStatus);
}
