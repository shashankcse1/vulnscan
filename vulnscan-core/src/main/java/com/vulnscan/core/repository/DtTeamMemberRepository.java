package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DtTeamMemberEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface DtTeamMemberRepository extends JpaRepository<DtTeamMemberEntity, UUID> {
    List<DtTeamMemberEntity> findByTeamIdOrderByUsernameAsc(UUID teamId);
    Optional<DtTeamMemberEntity> findByTeamIdAndUsername(UUID teamId, String username);
    long countByTeamId(UUID teamId);
    void deleteByTeamId(UUID teamId);
}
