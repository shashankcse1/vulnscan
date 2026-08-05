package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuArticleEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EuArticleRepository extends JpaRepository<EuArticleEntity, UUID> {
    List<EuArticleEntity> findByTenantIdOrderByCodeAsc(UUID tenantId);
    List<EuArticleEntity> findAllByOrderByCodeAsc();
    Optional<EuArticleEntity> findByTenantIdAndCode(UUID tenantId, String code);
    Optional<EuArticleEntity> findByCodeAndTenantIdIsNull(String code);
}
