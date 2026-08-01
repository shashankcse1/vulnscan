package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EdrIncidentEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EdrIncidentRepository extends JpaRepository<EdrIncidentEntity, UUID> {
    Optional<EdrIncidentEntity> findByProviderAndExternalId(String provider, String externalId);

    List<EdrIncidentEntity> findByStatusOrderByUpdatedAtDesc(String status);

    List<EdrIncidentEntity> findTop100ByOrderByUpdatedAtDesc();

    long countByStatus(String status);
}
