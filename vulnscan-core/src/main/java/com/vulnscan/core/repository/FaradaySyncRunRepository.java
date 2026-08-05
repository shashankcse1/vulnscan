package com.vulnscan.core.repository;

import com.vulnscan.core.entity.FaradaySyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface FaradaySyncRunRepository extends JpaRepository<FaradaySyncRunEntity, UUID> {
    List<FaradaySyncRunEntity> findAllByOrderByCreatedAtDesc();
}
