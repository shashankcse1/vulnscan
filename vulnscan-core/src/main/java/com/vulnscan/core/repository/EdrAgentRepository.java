package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EdrAgentEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EdrAgentRepository extends JpaRepository<EdrAgentEntity, UUID> {
    Optional<EdrAgentEntity> findByProviderAndHostname(String provider, String hostname);
    List<EdrAgentEntity> findByStatusIgnoreCase(String status);
    long countByContainedTrue();
}
