package com.vulnscan.core.repository;

import com.vulnscan.core.entity.IastAgentEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface IastAgentRepository extends JpaRepository<IastAgentEntity, UUID> {
    Optional<IastAgentEntity> findByAgentKey(String agentKey);
    List<IastAgentEntity> findTop100ByOrderByLastSeenAtDesc();
    List<IastAgentEntity> findByLanguageOrderByLastSeenAtDesc(String language);
}
