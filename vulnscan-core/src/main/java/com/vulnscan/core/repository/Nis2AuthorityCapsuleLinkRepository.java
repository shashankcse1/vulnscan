package com.vulnscan.core.repository;

import com.vulnscan.core.entity.Nis2AuthorityCapsuleLinkEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface Nis2AuthorityCapsuleLinkRepository extends JpaRepository<Nis2AuthorityCapsuleLinkEntity, UUID> {
    List<Nis2AuthorityCapsuleLinkEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<Nis2AuthorityCapsuleLinkEntity> findAllByOrderByCreatedAtDesc();
}
