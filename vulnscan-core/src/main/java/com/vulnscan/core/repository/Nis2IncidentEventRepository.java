package com.vulnscan.core.repository;

import com.vulnscan.core.entity.Nis2IncidentEventEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface Nis2IncidentEventRepository extends JpaRepository<Nis2IncidentEventEntity, UUID> {
    List<Nis2IncidentEventEntity> findByIncidentIdOrderByCreatedAtAsc(UUID incidentId);
    List<Nis2IncidentEventEntity> findByIncidentIdOrderByCreatedAtDesc(UUID incidentId);
}
