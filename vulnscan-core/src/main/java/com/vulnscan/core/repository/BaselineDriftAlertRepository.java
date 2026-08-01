package com.vulnscan.core.repository;

import com.vulnscan.core.entity.BaselineDriftAlertEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface BaselineDriftAlertRepository extends JpaRepository<BaselineDriftAlertEntity, UUID> {
    Optional<BaselineDriftAlertEntity> findFirstByApplicationIdOrderByUpdatedAtDesc(UUID applicationId);
}
