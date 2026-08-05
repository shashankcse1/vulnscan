package com.vulnscan.core.repository;

import com.vulnscan.core.entity.KicsQueryCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface KicsQueryCacheRepository extends JpaRepository<KicsQueryCacheEntity, UUID> {
    Optional<KicsQueryCacheEntity> findByQueryIdAndPlatform(String queryId, String platform);
    List<KicsQueryCacheEntity> findByQueryId(String queryId);
}
