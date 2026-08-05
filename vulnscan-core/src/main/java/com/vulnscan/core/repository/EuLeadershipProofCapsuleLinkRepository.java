package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuLeadershipProofCapsuleLinkEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuLeadershipProofCapsuleLinkRepository extends JpaRepository<EuLeadershipProofCapsuleLinkEntity, UUID> {
    List<EuLeadershipProofCapsuleLinkEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuLeadershipProofCapsuleLinkEntity> findAllByOrderByCreatedAtDesc();
}
