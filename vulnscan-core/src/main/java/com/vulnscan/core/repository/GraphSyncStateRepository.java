package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GraphSyncStateEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface GraphSyncStateRepository extends JpaRepository<GraphSyncStateEntity, UUID> {
    Optional<GraphSyncStateEntity> findFirstByBackendOrderByUpdatedAtDesc(String backend);
}
