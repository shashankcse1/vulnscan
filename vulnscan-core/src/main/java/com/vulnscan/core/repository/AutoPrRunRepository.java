package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AutoPrRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface AutoPrRunRepository extends JpaRepository<AutoPrRunEntity, UUID> {
    List<AutoPrRunEntity> findAllByOrderByCreatedAtDesc();
}
