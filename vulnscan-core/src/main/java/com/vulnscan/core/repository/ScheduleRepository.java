package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ScheduleEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface ScheduleRepository extends JpaRepository<ScheduleEntity, UUID> {
    List<ScheduleEntity> findByEnabledTrue();
}
