package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ApiTokenEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ApiTokenRepository extends JpaRepository<ApiTokenEntity, UUID> {
    Optional<ApiTokenEntity> findByTokenHashAndRevokedAtIsNull(String tokenHash);
    List<ApiTokenEntity> findAllByOrderByCreatedAtDesc();
    List<ApiTokenEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
