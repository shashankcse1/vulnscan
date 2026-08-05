package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuBundleCapsuleLinkEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuBundleCapsuleLinkRepository extends JpaRepository<EuBundleCapsuleLinkEntity, UUID> {
    List<EuBundleCapsuleLinkEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuBundleCapsuleLinkEntity> findAllByOrderByCreatedAtDesc();
}
