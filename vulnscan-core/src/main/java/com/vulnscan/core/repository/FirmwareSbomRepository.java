package com.vulnscan.core.repository;

import com.vulnscan.core.entity.FirmwareSbomEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface FirmwareSbomRepository extends JpaRepository<FirmwareSbomEntity, UUID> {
    Optional<FirmwareSbomEntity> findByTenantIdAndRemoteId(UUID tenantId, String remoteId);
    Optional<FirmwareSbomEntity> findByRemoteId(String remoteId);
    List<FirmwareSbomEntity> findAllByOrderByNameAsc();
    List<FirmwareSbomEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    List<FirmwareSbomEntity> findByDeviceModelContainingIgnoreCase(String deviceModel);
    long countByApplicationIdIsNotNull();
    long countBySource(String source);
}
