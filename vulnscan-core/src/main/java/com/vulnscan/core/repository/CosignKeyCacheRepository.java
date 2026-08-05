package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CosignKeyCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CosignKeyCacheRepository extends JpaRepository<CosignKeyCacheEntity, UUID> {
    Optional<CosignKeyCacheEntity> findByKeyIdAndIdentity(String keyId, String identity);
    List<CosignKeyCacheEntity> findByKeyId(String keyId);
}
