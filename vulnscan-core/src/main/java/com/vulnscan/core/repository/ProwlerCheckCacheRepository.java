package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ProwlerCheckCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ProwlerCheckCacheRepository extends JpaRepository<ProwlerCheckCacheEntity, UUID> {
    Optional<ProwlerCheckCacheEntity> findByCheckIdAndService(String checkId, String service);
    List<ProwlerCheckCacheEntity> findByCheckId(String checkId);
}
