package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuSlaBoardAlertCapsuleLinkEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuSlaBoardAlertCapsuleLinkRepository extends JpaRepository<EuSlaBoardAlertCapsuleLinkEntity, UUID> {
    List<EuSlaBoardAlertCapsuleLinkEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuSlaBoardAlertCapsuleLinkEntity> findAllByOrderByCreatedAtDesc();
}
