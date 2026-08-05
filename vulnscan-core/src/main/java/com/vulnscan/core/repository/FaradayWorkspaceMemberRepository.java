package com.vulnscan.core.repository;

import com.vulnscan.core.entity.FaradayWorkspaceMemberEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface FaradayWorkspaceMemberRepository extends JpaRepository<FaradayWorkspaceMemberEntity, UUID> {
    List<FaradayWorkspaceMemberEntity> findByWorkspaceIdOrderByCreatedAtDesc(UUID workspaceId);
    Optional<FaradayWorkspaceMemberEntity> findByWorkspaceIdAndSubjectIgnoreCase(UUID workspaceId, String subject);
    long countByWorkspaceId(UUID workspaceId);
}
