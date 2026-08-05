package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GitlabSdProjectEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface GitlabSdProjectRepository extends JpaRepository<GitlabSdProjectEntity, UUID> {
    Optional<GitlabSdProjectEntity> findByTenantIdAndProjectPath(UUID tenantId, String projectPath);
    Optional<GitlabSdProjectEntity> findByProjectPath(String projectPath);
    List<GitlabSdProjectEntity> findAllByOrderByOpenCountDescProjectPathAsc();
    List<GitlabSdProjectEntity> findByTenantIdOrderByOpenCountDescProjectPathAsc(UUID tenantId);
    List<GitlabSdProjectEntity> findByGroupPathOrderByOpenCountDesc(String groupPath);
    long countByApplicationIdIsNotNull();
}
