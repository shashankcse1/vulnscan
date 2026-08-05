package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SsoSessionEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SsoSessionRepository extends JpaRepository<SsoSessionEntity, UUID> {
    Optional<SsoSessionEntity> findByTokenSha256(String tokenSha256);
    List<SsoSessionEntity> findAllByOrderByIssuedAtDesc();
    List<SsoSessionEntity> findByTenantIdOrderByIssuedAtDesc(UUID tenantId);
    long countByProtocol(String protocol);
    long countBySeedTrue();
}
