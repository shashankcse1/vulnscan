package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OsqueryQueryCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface OsqueryQueryCacheRepository extends JpaRepository<OsqueryQueryCacheEntity, UUID> {
    Optional<OsqueryQueryCacheEntity> findByQueryNameAndPlatform(String queryName, String platform);
    List<OsqueryQueryCacheEntity> findByQueryName(String queryName);
}
