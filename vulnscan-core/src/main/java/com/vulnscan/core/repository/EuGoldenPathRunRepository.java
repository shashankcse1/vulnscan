package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuGoldenPathRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EuGoldenPathRunRepository extends JpaRepository<EuGoldenPathRunEntity, UUID> {
    List<EuGoldenPathRunEntity> findAllByOrderByCreatedAtDesc();
    List<EuGoldenPathRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    Optional<EuGoldenPathRunEntity> findFirstByTenantIdAndStatusOrderByCreatedAtDesc(UUID tenantId, String status);
    Optional<EuGoldenPathRunEntity> findFirstByStatusOrderByCreatedAtDesc(String status);
}
