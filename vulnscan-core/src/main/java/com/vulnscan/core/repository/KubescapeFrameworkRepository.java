package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KubescapeFrameworkEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KubescapeFrameworkRepository extends JpaRepository<KubescapeFrameworkEntity, UUID> {
    Optional<KubescapeFrameworkEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<KubescapeFrameworkEntity> findByRemoteId(String remoteId);
    List<KubescapeFrameworkEntity> findAllByOrderByNameAsc();
    List<KubescapeFrameworkEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countBySource(String source);
}
