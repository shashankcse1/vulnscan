package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraDossierSectionEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraDossierSectionRepository extends JpaRepository<CraDossierSectionEntity, UUID> {
    List<CraDossierSectionEntity> findByDossierIdOrderByCodeAsc(UUID dossierId);
    void deleteByDossierId(UUID dossierId);
}
