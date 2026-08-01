package com.vulnscan.core.repository;

import com.vulnscan.core.entity.SecurityAlertEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SecurityAlertRepository extends JpaRepository<SecurityAlertEntity, UUID> {
    List<SecurityAlertEntity> findAllByOrderByUpdatedAtDescCreatedAtDesc();
    List<SecurityAlertEntity> findByStateOrderByUpdatedAtDesc(String state);
    List<SecurityAlertEntity> findByOwnerRepoOrderByUpdatedAtDesc(String ownerRepo);
    Optional<SecurityAlertEntity> findByOwnerRepoAndGithubAlertNumber(String ownerRepo, Integer githubAlertNumber);
    long countByState(String state);
}
