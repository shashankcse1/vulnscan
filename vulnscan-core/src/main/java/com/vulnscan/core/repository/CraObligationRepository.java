package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraObligationEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CraObligationRepository extends JpaRepository<CraObligationEntity, UUID> {
    Optional<CraObligationEntity> findByTenantIdAndProductIdAndCode(UUID tenantId, UUID productId, String code);
    List<CraObligationEntity> findAllByOrderByCodeAsc();
    List<CraObligationEntity> findByTenantIdOrderByCodeAsc(UUID tenantId);
    List<CraObligationEntity> findByProductIdOrderByCodeAsc(UUID productId);
    List<CraObligationEntity> findByTenantIdAndProductIdOrderByCodeAsc(UUID tenantId, UUID productId);
    long countByStatus(String status);
    long countByFramework(String framework);
    long countByTenantIdAndStatus(UUID tenantId, String status);
}
