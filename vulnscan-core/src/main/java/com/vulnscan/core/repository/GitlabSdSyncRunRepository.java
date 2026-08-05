package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GitlabSdSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface GitlabSdSyncRunRepository extends JpaRepository<GitlabSdSyncRunEntity, UUID> {
    List<GitlabSdSyncRunEntity> findTop50ByOrderByCreatedAtDesc();
}
