package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TenantDataKeyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TenantDataKeyRepository extends JpaRepository<TenantDataKeyEntity, UUID> {
    Optional<TenantDataKeyEntity> findByTenantId(UUID tenantId);
    Optional<TenantDataKeyEntity> findByKeyId(String keyId);
    List<TenantDataKeyEntity> findAllByOrderByCreatedAtDesc();
}
