package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ApplicationEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ApplicationRepository extends JpaRepository<ApplicationEntity, UUID> {
    Optional<ApplicationEntity> findByName(String name);

    Optional<ApplicationEntity> findByNameAndVersion(String name, String version);

    List<ApplicationEntity> findByProductTypeIdOrderByNameAsc(UUID productTypeId);

    long countByProductTypeIdIsNotNull();

    long countByProductTypeId(UUID productTypeId);
}
