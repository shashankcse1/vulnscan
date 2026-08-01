package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CodeScanningAlertEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CodeScanningAlertRepository extends JpaRepository<CodeScanningAlertEntity, UUID> {
    List<CodeScanningAlertEntity> findAllByOrderByUpdatedAtDescCreatedAtDesc();
    Optional<CodeScanningAlertEntity> findByOwnerRepoAndGithubAlertNumber(String ownerRepo, Integer githubAlertNumber);
    long countByState(String state);
}
