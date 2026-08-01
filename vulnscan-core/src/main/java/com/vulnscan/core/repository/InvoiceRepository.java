package com.vulnscan.core.repository;

import com.vulnscan.core.entity.InvoiceEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface InvoiceRepository extends JpaRepository<InvoiceEntity, UUID> {
    List<InvoiceEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
