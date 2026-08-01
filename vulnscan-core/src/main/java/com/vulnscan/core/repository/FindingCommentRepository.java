package com.vulnscan.core.repository;

import com.vulnscan.core.entity.FindingCommentEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface FindingCommentRepository extends JpaRepository<FindingCommentEntity, UUID> {
    List<FindingCommentEntity> findByFindingIdOrderByCreatedAtAsc(UUID findingId);
}
