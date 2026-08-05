package com.vulnscan.core.repository;

import com.vulnscan.core.entity.OpaSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface OpaSyncRunRepository extends JpaRepository<OpaSyncRunEntity, UUID> {
    List<OpaSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
