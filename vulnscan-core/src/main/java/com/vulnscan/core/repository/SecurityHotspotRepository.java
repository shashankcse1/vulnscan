package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SecurityHotspotEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SecurityHotspotRepository extends JpaRepository<SecurityHotspotEntity, UUID> {
    List<SecurityHotspotEntity> findAllByOrderByUpdatedAtDescCreatedAtDesc();
    Optional<SecurityHotspotEntity> findByTenantIdAndFingerprint(UUID tenantId, String fingerprint);
    Optional<SecurityHotspotEntity> findByFingerprint(String fingerprint);
    long countByStatus(String status);
}
