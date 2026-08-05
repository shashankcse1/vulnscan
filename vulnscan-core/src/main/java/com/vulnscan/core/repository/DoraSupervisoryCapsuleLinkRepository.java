package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DoraSupervisoryCapsuleLinkEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface DoraSupervisoryCapsuleLinkRepository extends JpaRepository<DoraSupervisoryCapsuleLinkEntity, UUID> {
    List<DoraSupervisoryCapsuleLinkEntity> findAllByOrderByCreatedAtDesc();
    List<DoraSupervisoryCapsuleLinkEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
