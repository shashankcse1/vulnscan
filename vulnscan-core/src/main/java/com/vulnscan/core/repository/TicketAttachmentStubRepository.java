package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TicketAttachmentStubEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface TicketAttachmentStubRepository extends JpaRepository<TicketAttachmentStubEntity, UUID> {
    List<TicketAttachmentStubEntity> findByTicketKeyOrderByCreatedAtDesc(String ticketKey);
}
