package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ChainguardImageCacheEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ChainguardImageCacheRepository extends JpaRepository<ChainguardImageCacheEntity, UUID> {
    Optional<ChainguardImageCacheEntity> findByImageRefAndReplaces(String imageRef, String replaces);
    List<ChainguardImageCacheEntity> findByImageRef(String imageRef);
}
