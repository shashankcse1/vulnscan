package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KubescapeControlCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KubescapeControlCacheRepository extends JpaRepository<KubescapeControlCacheEntity, UUID> {
    Optional<KubescapeControlCacheEntity> findByControlIdAndCategory(String controlId, String category);
    List<KubescapeControlCacheEntity> findByControlId(String controlId);
}
