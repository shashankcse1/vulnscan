package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class GraphQueryServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @InjectMocks GraphQueryService service;

    @Test
    void filtersPublicS3AndPaths() {
        UUID a = UUID.randomUUID();
        UUID b = UUID.randomUUID();
        CloudAssetEntity s3 = asset(a, "s3", "pii-bucket", true);
        CloudAssetEntity role = asset(b, "iam-role", "AppRole", false);
        CloudAssetEdgeEntity e = new CloudAssetEdgeEntity();
        e.setId(UUID.randomUUID());
        e.setFromAssetId(b);
        e.setToAssetId(a);
        e.setRelation("can-access");
        when(assetRepository.findAll()).thenReturn(List.of(s3, role));
        when(edgeRepository.findAll()).thenReturn(List.of(e));

        Map<String, Object> res = service.query(Map.of(
                "type", "s3",
                "publicOnly", "true",
                "relation", "can-access",
                "pathFrom", b.toString(),
                "depth", "2"
        ));
        assertEquals(1, res.get("nodeCount"));
        assertEquals(1, res.get("edgeCount"));
        assertTrue(((List<?>) res.get("paths")).size() >= 1);
    }

    private static CloudAssetEntity asset(UUID id, String type, String name, boolean pub) {
        CloudAssetEntity a = new CloudAssetEntity();
        a.setId(id);
        a.setProvider("aws");
        a.setAssetType(type);
        a.setName(name);
        a.setExternalId(name);
        a.setPublicExposure(pub);
        a.setAccountId("1");
        return a;
    }
}
