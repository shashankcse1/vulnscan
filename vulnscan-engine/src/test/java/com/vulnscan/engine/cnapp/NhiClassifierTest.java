package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NhiClassifierTest {

    @Test
    void classifiesCanonicalAndAgenticTypes() {
        assertTrue(NhiClassifier.isNhiType("iam-role"));
        assertTrue(NhiClassifier.isNhiType("workload-identity"));
        assertTrue(NhiClassifier.isNhiType("ai-agent"));
        assertTrue(NhiClassifier.isNhiType("oauth-app"));
        assertFalse(NhiClassifier.isNhiType("s3"));
        assertFalse(NhiClassifier.isNhiType(null));
    }

    @Test
    void detectsAgenticFromMetadataAndType() {
        CloudAssetEntity agent = asset("ai-agent", "support-bot", null, null);
        assertTrue(NhiClassifier.isAgentic(agent));

        CloudAssetEntity named = asset("iam-role", "copilot-studio-runner",
                null, "{\"purpose\":\"mcp-server tool caller\"}");
        assertTrue(NhiClassifier.isAgentic(named));

        CloudAssetEntity plain = asset("iam-role", "AppRole", null, "{}");
        assertFalse(NhiClassifier.isAgentic(plain));
    }

    @Test
    void lifecycleAndOwnershipAndRotation() {
        CloudAssetEntity orphan = asset("service-account", "old-sa",
                "{}", "{\"unused\":true,\"lastUsed\":\"never\"}");
        assertTrue(NhiClassifier.isUnused(orphan));
        assertTrue(NhiClassifier.ownerless(orphan));
        assertEquals("ORPHANED", NhiClassifier.lifecycleStatus(orphan, false));

        CloudAssetEntity owned = asset("iam-role", "AppRole",
                "{\"owner\":\"alice\",\"team\":\"platform\"}",
                "{\"lastUsed\":\"2026-07-01\",\"keyAgeDays\":120}");
        assertEquals(List.of("alice", "platform"), NhiClassifier.owners(owned));
        assertTrue(NhiClassifier.rotationOverdue(owned));
        assertEquals("ROTATION_DUE", NhiClassifier.lifecycleStatus(owned, true));
    }

    @Test
    void riskScoreElevatesAdminUnusedOwnerlessAgentic() {
        int high = NhiClassifier.riskScore(true, true, true, true, true, true, true, true, 10);
        assertTrue(high >= 70);
        assertEquals("CRITICAL", NhiClassifier.severityForScore(high));
        int low = NhiClassifier.riskScore(false, false, false, false, false, false, false, false, 0);
        assertEquals(0, low);
        assertEquals("LOW", NhiClassifier.severityForScore(low));
    }

    private static CloudAssetEntity asset(String type, String name, String tags, String meta) {
        CloudAssetEntity a = new CloudAssetEntity();
        a.setId(UUID.randomUUID());
        a.setProvider("aws");
        a.setAssetType(type);
        a.setName(name);
        a.setTagsJson(tags);
        a.setMetadataJson(meta);
        return a;
    }
}
