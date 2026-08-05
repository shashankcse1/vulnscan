package com.vulnscan.core.repository;

import com.vulnscan.core.entity.FaradayWorkspaceAclEvaluationEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface FaradayWorkspaceAclEvaluationRepository extends JpaRepository<FaradayWorkspaceAclEvaluationEntity, UUID> {
    List<FaradayWorkspaceAclEvaluationEntity> findTop100ByWorkspaceIdOrderByCreatedAtDesc(UUID workspaceId);
    long countByWorkspaceId(UUID workspaceId);
    long countByWorkspaceIdAndDecision(UUID workspaceId, String decision);
}
