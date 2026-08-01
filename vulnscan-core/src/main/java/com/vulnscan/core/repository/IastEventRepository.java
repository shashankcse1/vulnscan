package com.vulnscan.core.repository;

import com.vulnscan.core.entity.IastEventEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface IastEventRepository extends JpaRepository<IastEventEntity, UUID> {
    List<IastEventEntity> findTop100ByOrderByCreatedAtDesc();
    List<IastEventEntity> findByAppNameOrderByCreatedAtDesc(String appName);
}
