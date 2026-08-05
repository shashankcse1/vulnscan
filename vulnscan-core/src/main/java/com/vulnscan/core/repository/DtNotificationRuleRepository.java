package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DtNotificationRuleEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface DtNotificationRuleRepository extends JpaRepository<DtNotificationRuleEntity, UUID> {
    Optional<DtNotificationRuleEntity> findByTenantIdAndDtRuleUuid(UUID tenantId, String dtRuleUuid);
    Optional<DtNotificationRuleEntity> findByDtRuleUuid(String dtRuleUuid);
    List<DtNotificationRuleEntity> findAllByOrderByNameAsc();
    List<DtNotificationRuleEntity> findByTenantIdOrderByNameAsc(UUID tenantId);
    long countByEnabledTrue();
    long countByLocalChannelIdIsNotNull();
    long countBySource(String source);
}
