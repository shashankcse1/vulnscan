package com.vulnscan.core.repository;

import com.vulnscan.core.entity.RegistryProjectImageEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface RegistryProjectImageRepository extends JpaRepository<RegistryProjectImageEntity, UUID> {
    List<RegistryProjectImageEntity> findByProjectIdOrderByLastSeenAtDesc(UUID projectId);

    void deleteByProjectId(UUID projectId);
}
