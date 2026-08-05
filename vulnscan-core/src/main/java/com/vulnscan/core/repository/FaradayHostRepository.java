package com.vulnscan.core.repository;

import com.vulnscan.core.entity.FaradayHostEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface FaradayHostRepository extends JpaRepository<FaradayHostEntity, UUID> {
    List<FaradayHostEntity> findByWorkspaceIdOrderByNameAsc(UUID workspaceId);
    Optional<FaradayHostEntity> findByWorkspaceIdAndName(UUID workspaceId, String name);
    long countByWorkspaceId(UUID workspaceId);
    void deleteByWorkspaceId(UUID workspaceId);
}
