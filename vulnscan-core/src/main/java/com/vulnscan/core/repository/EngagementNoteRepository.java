package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EngagementNoteEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EngagementNoteRepository extends JpaRepository<EngagementNoteEntity, UUID> {
    List<EngagementNoteEntity> findByEngagementIdOrderByCreatedAtDesc(UUID engagementId);
    long countByEngagementId(UUID engagementId);
}
