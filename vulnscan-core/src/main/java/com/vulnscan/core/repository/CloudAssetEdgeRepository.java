package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CloudAssetEdgeRepository extends JpaRepository<CloudAssetEdgeEntity, UUID> {
    List<CloudAssetEdgeEntity> findByFromAssetId(UUID fromAssetId);
    List<CloudAssetEdgeEntity> findAll();
    boolean existsByFromAssetIdAndToAssetIdAndRelation(UUID fromAssetId, UUID toAssetId, String relation);
}
