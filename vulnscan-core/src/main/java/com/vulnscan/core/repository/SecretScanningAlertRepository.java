package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SecretScanningAlertEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SecretScanningAlertRepository extends JpaRepository<SecretScanningAlertEntity, UUID> {
    List<SecretScanningAlertEntity> findAllByOrderByUpdatedAtDescCreatedAtDesc();
    Optional<SecretScanningAlertEntity> findByOwnerRepoAndGithubAlertNumber(String ownerRepo, Integer githubAlertNumber);
    long countByState(String state);
}
