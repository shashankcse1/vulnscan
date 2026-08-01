package com.vulnscan.core.repository;

import com.vulnscan.core.entity.JiraFieldSyncStateEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface JiraFieldSyncStateRepository extends JpaRepository<JiraFieldSyncStateEntity, UUID> {
    Optional<JiraFieldSyncStateEntity> findByTicketKeyAndFieldMapId(String ticketKey, UUID fieldMapId);
    List<JiraFieldSyncStateEntity> findByTicketKeyOrderByLastSyncedAtDesc(String ticketKey);
}
