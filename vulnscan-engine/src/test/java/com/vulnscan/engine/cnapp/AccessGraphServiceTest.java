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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

/**
 * Access Graph pack: reverse who-can walk, forward access-path walk, and NHI classification —
 * built on the same public/admin/can-access inventory graph fixture pattern used by
 * {@link AttackPathRankerServiceTest} / {@code samples/cloud/inventory-fixture.json}
 * (ec2 --assumes--> iam-role --can-access--> s3 bucket, with the role also carrying an
 * AdministratorAccess policy so CIEM flags it admin-equivalent).
 */
@ExtendWith(MockitoExtension.class)
class AccessGraphServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;

    private AccessGraphService service;

    private CloudAssetEntity ec2;
    private CloudAssetEntity role;
    private CloudAssetEntity bucket;

    @BeforeEach
    void setUp() {
        ec2 = new CloudAssetEntity();
        ec2.setId(UUID.randomUUID());
        ec2.setProvider("aws");
        ec2.setAssetType("ec2");
        ec2.setName("i-pub-web");
        ec2.setExternalId("i-pub-web");
        ec2.setPublicExposure(true);

        role = new CloudAssetEntity();
        role.setId(UUID.randomUUID());
        role.setProvider("aws");
        role.setAssetType("iam-role");
        role.setName("AdminRole");
        role.setExternalId("arn:aws:iam::111122223333:role/AdminRole");
        role.setMetadataJson("{\"AdministratorAccess\":true,\"PolicyDocument\":{\"Statement\":"
                + "[{\"Action\":\"*\",\"Resource\":\"*\",\"Effect\":\"Allow\"}]}}");

        bucket = new CloudAssetEntity();
        bucket.setId(UUID.randomUUID());
        bucket.setProvider("aws");
        bucket.setAssetType("s3");
        bucket.setName("pii-demo");
        bucket.setExternalId("s3://pii-demo");
        bucket.setPublicExposure(true);
        bucket.setTagsJson("{\"classification\":[\"PII\"]}");

        CloudAssetEdgeEntity assumes = new CloudAssetEdgeEntity();
        assumes.setId(UUID.randomUUID());
        assumes.setFromAssetId(ec2.getId());
        assumes.setToAssetId(role.getId());
        assumes.setRelation("assumes");

        CloudAssetEdgeEntity canAccess = new CloudAssetEdgeEntity();
        canAccess.setId(UUID.randomUUID());
        canAccess.setFromAssetId(role.getId());
        canAccess.setToAssetId(bucket.getId());
        canAccess.setRelation("can-access");

        when(assetRepository.findAll()).thenReturn(List.of(ec2, role, bucket));
        when(edgeRepository.findAll()).thenReturn(List.of(assumes, canAccess));

        CiemEntitlementService ciem = new CiemEntitlementService(assetRepository, edgeRepository);
        service = new AccessGraphService(assetRepository, edgeRepository, ciem);
    }

    @Test
    void whoCanWalksBackFromResourceToPrincipal() {
        Map<String, Object> res = service.whoCan("pii-demo", 10, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> principals = (List<Map<String, Object>>) res.get("principals");
        assertTrue(((Number) res.get("count")).intValue() >= 1);
        assertTrue(principals.stream().anyMatch(p -> "AdminRole".equals(p.get("principal"))));
        Map<String, Object> adminRoleRow = principals.stream()
                .filter(p -> "AdminRole".equals(p.get("principal"))).findFirst().orElseThrow();
        assertEquals(1, ((Number) adminRoleRow.get("hops")).intValue());
        assertTrue(String.valueOf(adminRoleRow.get("path")).contains("can-access"));
        assertEquals("write", adminRoleRow.get("privilegeTier"));
    }

    @Test
    void whoCanReturnsEmptyForUnmatchedResource() {
        Map<String, Object> res = service.whoCan("does-not-exist-anywhere", 10, null);
        assertEquals(0, ((Number) res.get("count")).intValue());
    }

    @Test
    void accessPathsWalksForwardFromPrincipalToResource() {
        Map<String, Object> res = service.accessPaths("i-pub-web", "pii-demo", 10, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> paths = (List<Map<String, Object>>) res.get("paths");
        assertTrue(((Number) res.get("count")).intValue() >= 1);
        Map<String, Object> shortest = paths.get(0);
        assertEquals(2, ((Number) shortest.get("hops")).intValue());
        assertTrue(String.valueOf(shortest.get("path")).contains("assumes"));
        assertTrue(String.valueOf(shortest.get("path")).contains("can-access"));
        assertTrue(shortest.containsKey("hopDetails"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> hopDetails = (List<Map<String, Object>>) shortest.get("hopDetails");
        assertTrue(hopDetails.stream().anyMatch(h -> "entry".equals(h.get("kind"))));
        assertTrue(hopDetails.stream().anyMatch(h -> "asset".equals(h.get("kind"))
                && bucket.getId().toString().equals(h.get("assetId"))));
    }

    @Test
    void nhiClassifiesIamRoleAsNonHumanIdentityWithAdminFlag() {
        Map<String, Object> res = service.nhi(10, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) res.get("principals");
        assertEquals(1, rows.size());
        Map<String, Object> row = rows.get(0);
        assertEquals("AdminRole", row.get("principal"));
        assertEquals(Boolean.TRUE, row.get("adminEquivalent"));
        assertEquals("iam-role", row.get("type"));
        assertTrue(row.containsKey("lifecycle"));
        assertTrue(row.containsKey("owners"));
        assertTrue(row.containsKey("riskScore"));
        assertEquals(Boolean.TRUE, row.get("ownerless"));
    }

    @Test
    void summaryIncludesOwnerlessAndAgenticNhiCounts() {
        Map<String, Object> res = service.summary(null);
        assertTrue(res.containsKey("ownerlessNhi"));
        assertTrue(res.containsKey("agenticNhi"));
        assertEquals(1, ((Number) res.get("ownerlessNhi")).intValue());
    }

    @Test
    void summaryCountsPrincipalsAdminsAndAccessEdges() {
        Map<String, Object> res = service.summary(null);
        assertEquals(1, ((Number) res.get("principals")).intValue());
        assertEquals(1, ((Number) res.get("nhi")).intValue());
        assertEquals(1, ((Number) res.get("adminEquivalent")).intValue());
        assertEquals(1, ((Number) res.get("dataStoresWithAccess")).intValue());
        assertTrue(((Number) res.get("accessEdges")).intValue() >= 2);
        assertTrue(String.valueOf(res.get("cue")).toLowerCase().contains("veza"));
    }

    @Test
    void dspmAccessFindsPrincipalsReachingDataStore() {
        Map<String, Object> res = service.dspmAccess("pii-demo", 10, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> principals = (List<Map<String, Object>>) res.get("principals");
        assertTrue(principals.stream().anyMatch(p -> "AdminRole".equals(p.get("principal"))));
    }

    @Test
    void accessPathIssuesFlagsAdminNhiReachingPublicData() {
        Map<String, Object> res = service.accessPathIssues(10, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> issues = (List<Map<String, Object>>) res.get("issues");
        assertFalse(issues.isEmpty());
        assertTrue(issues.stream().allMatch(i -> "ACCESS_PATH".equals(i.get("type"))));
        assertTrue(issues.stream().anyMatch(i -> "AdminRole".equals(i.get("principal"))
                && "pii-demo".equals(i.get("resource"))));
    }
}
