package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SuppressionEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface SuppressionRepository extends JpaRepository<SuppressionEntity, UUID> {
    Optional<SuppressionEntity> findByFingerprint(String fingerprint);
}
