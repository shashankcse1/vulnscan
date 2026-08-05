package com.vulnscan.core.repository;

import com.vulnscan.core.entity.MsspEuScorecardCapsuleLinkEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface MsspEuScorecardCapsuleLinkRepository extends JpaRepository<MsspEuScorecardCapsuleLinkEntity, UUID> {
    List<MsspEuScorecardCapsuleLinkEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<MsspEuScorecardCapsuleLinkEntity> findAllByOrderByCreatedAtDesc();
}
