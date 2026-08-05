package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.engine.ciem.CiemEntitlementService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class NhiGovernanceServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;

    private NhiGovernanceService service;
    private CloudAssetEntity adminRole;
    private CloudAssetEntity orphanSa;
    private CloudAssetEntity aiAgent;
    private CloudAssetEntity bucket;

    @BeforeEach
    void setUp() {
        adminRole = asset("iam-role", "AdminRole",
                null,
                "{\"AdministratorAccess\":true,\"PolicyDocument\":{\"Statement\":"
                        + "[{\"Action\":\"*\",\"Resource\":\"*\",\"Effect\":\"Allow\"}]}}");
        orphanSa = asset("service-account", "legacy-sa",
                null,
                "{\"unused\":true,\"lastUsed\":\"never\",\"keyAgeDays\":200}");
        aiAgent = asset("ai-agent", "support-copilot-agent",
                "{\"owner\":\"secops\"}",
                "{\"lastUsed\":\"2026-07-20\",\"purpose\":\"agentic tool caller\"}");
        bucket = asset("s3", "pii-demo", "{\"classification\":[\"PII\"]}", "{}");
        bucket.setPublicExposure(true);

        CloudAssetEdgeEntity canAccess = edge(adminRole.getId(), bucket.getId(), "can-access");
        CloudAssetEdgeEntity agentAccess = edge(aiAgent.getId(), bucket.getId(), "can-access");

        when(assetRepository.findAll()).thenReturn(List.of(adminRole, orphanSa, aiAgent, bucket));
        when(edgeRepository.findAll()).thenReturn(List.of(canAccess, agentAccess));

        CiemEntitlementService ciem = new CiemEntitlementService(assetRepository, edgeRepository);
        service = new NhiGovernanceService(assetRepository, edgeRepository, ciem);
    }

    @Test
    void governanceRanksAdminAndSurfacesOwnerlessLifecycleAgentic() {
        Map<String, Object> gov = service.governance(20, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) gov.get("principals");
        assertTrue(rows.size() >= 3);
        assertTrue(((Number) gov.get("ownerless")).intValue() >= 1);
        assertTrue(((Number) gov.get("agentic")).intValue() >= 1);
        assertTrue(((Number) gov.get("orphaned")).intValue() >= 1);

        Map<String, Object> orphan = rows.stream()
                .filter(r -> "legacy-sa".equals(r.get("principal"))).findFirst().orElseThrow();
        assertEquals(Boolean.TRUE, orphan.get("ownerless"));
        assertEquals("ORPHANED", orphan.get("lifecycle"));
        assertTrue(((Number) orphan.get("riskScore")).intValue() > 0);

        Map<String, Object> agent = rows.stream()
                .filter(r -> "support-copilot-agent".equals(r.get("principal"))).findFirst().orElseThrow();
        assertEquals(Boolean.TRUE, agent.get("agentic"));
        @SuppressWarnings("unchecked")
        List<String> challenges = (List<String>) agent.get("challenges");
        assertTrue(challenges.contains("AGENTIC_AI") || challenges.contains("BLAST_RADIUS"));
    }

    @Test
    void openChallengesMarksOwnershipLifecycleAgenticAndBlast() {
        Map<String, Object> out = service.openChallenges(null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> challenges = (List<Map<String, Object>>) out.get("challenges");
        assertEquals(7, challenges.size());
        assertTrue(((Number) out.get("openCount")).intValue() >= 3);
        assertTrue(challenges.stream().anyMatch(c ->
                "OWNERSHIP_GAP".equals(c.get("id")) && Boolean.TRUE.equals(c.get("open"))));
        assertTrue(challenges.stream().anyMatch(c ->
                "AGENTIC_AI".equals(c.get("id")) && Boolean.TRUE.equals(c.get("open"))));
        assertTrue(challenges.stream().anyMatch(c ->
                "LIFECYCLE_GAP".equals(c.get("id")) && Boolean.TRUE.equals(c.get("open"))));
    }

    private static CloudAssetEntity asset(String type, String name, String tags, String meta) {
        CloudAssetEntity a = new CloudAssetEntity();
        a.setId(UUID.randomUUID());
        a.setProvider("aws");
        a.setAssetType(type);
        a.setName(name);
        a.setExternalId(name);
        a.setAccountId("111122223333");
        a.setTagsJson(tags);
        a.setMetadataJson(meta);
        return a;
    }

    private static CloudAssetEdgeEntity edge(UUID from, UUID to, String rel) {
        CloudAssetEdgeEntity e = new CloudAssetEdgeEntity();
        e.setId(UUID.randomUUID());
        e.setFromAssetId(from);
        e.setToAssetId(to);
        e.setRelation(rel);
        return e;
    }
}
