package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CvdCaseEventEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CvdCaseEventRepository extends JpaRepository<CvdCaseEventEntity, UUID> {
    List<CvdCaseEventEntity> findByCaseIdOrderByCreatedAtAsc(UUID caseId);
    List<CvdCaseEventEntity> findByCaseIdOrderByCreatedAtDesc(UUID caseId);
}
