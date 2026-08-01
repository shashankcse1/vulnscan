package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SonarIssueEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SonarIssueRepository extends JpaRepository<SonarIssueEntity, UUID> {
    List<SonarIssueEntity> findAllByOrderByUpdatedAtDescCreatedAtDesc();
    Optional<SonarIssueEntity> findByTenantIdAndFingerprint(UUID tenantId, String fingerprint);
    Optional<SonarIssueEntity> findByFingerprint(String fingerprint);
    long countByStatus(String status);
}
