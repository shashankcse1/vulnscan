package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ProductTypeEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ProductTypeRepository extends JpaRepository<ProductTypeEntity, UUID> {
    Optional<ProductTypeEntity> findByTenantIdAndName(UUID tenantId, String name);
    Optional<ProductTypeEntity> findByName(String name);
    List<ProductTypeEntity> findAllByOrderByNameAsc();
    List<ProductTypeEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    List<ProductTypeEntity> findByActiveTrueOrderByNameAsc();
    long countByActiveTrue();
    long countBySource(String source);
}