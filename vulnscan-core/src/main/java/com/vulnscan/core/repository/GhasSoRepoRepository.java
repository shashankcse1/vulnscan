package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GhasSoRepoEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface GhasSoRepoRepository extends JpaRepository<GhasSoRepoEntity, UUID> {
    Optional<GhasSoRepoEntity> findByTenantIdAndOwnerRepo(UUID tenantId, String ownerRepo);
    Optional<GhasSoRepoEntity> findByOwnerRepo(String ownerRepo);
    List<GhasSoRepoEntity> findAllByOrderByDependabotOpenDescOwnerRepoAsc();
    List<GhasSoRepoEntity> findByTenantIdOrderByDependabotOpenDescOwnerRepoAsc(UUID tenantId);
    long countByApplicationIdIsNotNull();
}
