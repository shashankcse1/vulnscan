package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EdrAlertEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EdrAlertRepository extends JpaRepository<EdrAlertEntity, UUID> {
    List<EdrAlertEntity> findByStatusOrderByCreatedAtDesc(String status);
    List<EdrAlertEntity> findTop100ByOrderByCreatedAtDesc();
    long countByStatus(String status);
    java.util.Optional<EdrAlertEntity> findByProviderAndExternalId(String provider, String externalId);
}
