package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DoraRoiEntryEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface DoraRoiEntryRepository extends JpaRepository<DoraRoiEntryEntity, UUID> {
    Optional<DoraRoiEntryEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<DoraRoiEntryEntity> findByRemoteId(String remoteId);
    List<DoraRoiEntryEntity> findAllByOrderByProviderNameAsc();
    List<DoraRoiEntryEntity> findByTenantIdOrderByProviderNameAsc(UUID tenantId);
}
