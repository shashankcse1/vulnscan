package com.vulnscan.core.repository;

import com.vulnscan.core.entity.RegistryCveAllowlistItemEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RegistryCveAllowlistItemRepository extends JpaRepository<RegistryCveAllowlistItemEntity, UUID> {
    List<RegistryCveAllowlistItemEntity> findByProjectIdOrderByCreatedAtDesc(UUID projectId);
    Optional<RegistryCveAllowlistItemEntity> findByProjectIdAndCveId(UUID projectId, String cveId);
    long countByProjectId(UUID projectId);
    void deleteByProjectIdAndId(UUID projectId, UUID id);
}
