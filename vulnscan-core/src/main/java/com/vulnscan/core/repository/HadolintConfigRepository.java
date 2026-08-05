package com.vulnscan.core.repository;

import com.vulnscan.core.entity.HadolintConfigEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface HadolintConfigRepository extends JpaRepository<HadolintConfigEntity, UUID> {
    Optional<HadolintConfigEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<HadolintConfigEntity> findByRemoteId(String remoteId);
    List<HadolintConfigEntity> findAllByOrderByNameAsc();
    List<HadolintConfigEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
