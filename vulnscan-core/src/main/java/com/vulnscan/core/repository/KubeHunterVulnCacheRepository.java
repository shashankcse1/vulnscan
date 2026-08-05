package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KubeHunterVulnCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KubeHunterVulnCacheRepository extends JpaRepository<KubeHunterVulnCacheEntity, UUID> {
    Optional<KubeHunterVulnCacheEntity> findByVidAndCategory(String vid, String category);
    List<KubeHunterVulnCacheEntity> findByVid(String vid);
}
