package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SsoGroupSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SsoGroupSyncRunRepository extends JpaRepository<SsoGroupSyncRunEntity, UUID> {
    List<SsoGroupSyncRunEntity> findTop50ByOrderByCreatedAtDesc();
}
