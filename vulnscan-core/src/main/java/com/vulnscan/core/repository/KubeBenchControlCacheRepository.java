package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KubeBenchControlCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KubeBenchControlCacheRepository extends JpaRepository<KubeBenchControlCacheEntity, UUID> {
    Optional<KubeBenchControlCacheEntity> findByControlIdAndSection(String controlId, String section);
    List<KubeBenchControlCacheEntity> findByControlId(String controlId);
}
