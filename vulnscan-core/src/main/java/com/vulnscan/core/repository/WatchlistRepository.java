package com.vulnscan.core.repository;

import com.vulnscan.core.entity.WatchlistEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface WatchlistRepository extends JpaRepository<WatchlistEntity, UUID> {
    List<WatchlistEntity> findByEnabledTrue();
    List<WatchlistEntity> findByTenantIdOrTenantIdIsNull(UUID tenantId);
}
