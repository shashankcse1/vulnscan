package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AirGapDomainStateEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AirGapDomainStateRepository extends JpaRepository<AirGapDomainStateEntity, UUID> {
    List<AirGapDomainStateEntity> findByTenantIdOrderByDomainAsc(UUID tenantId);
    Optional<AirGapDomainStateEntity> findByTenantIdAndDomain(UUID tenantId, String domain);
}
