package com.vulnscan.core.repository;

import com.vulnscan.core.entity.NotificationChannelEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface NotificationChannelRepository extends JpaRepository<NotificationChannelEntity, UUID> {
    List<NotificationChannelEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);

    List<NotificationChannelEntity> findByEnabledTrue();
}
