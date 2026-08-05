package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AirGapTransferReceiptEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface AirGapTransferReceiptRepository extends JpaRepository<AirGapTransferReceiptEntity, UUID> {
    List<AirGapTransferReceiptEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<AirGapTransferReceiptEntity> findAllByOrderByCreatedAtDesc();
}
