package com.vulnscan.engine.cnapp;

import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import com.vulnscan.engine.correlate.ThreatIntelService;
import com.vulnscan.engine.external.ProcessRunner;
import com.vulnscan.engine.external.TrivyFsRunner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@ExtendWith(MockitoExtension.class)
class SnapshotMountWorkerTest {

    @Mock ProcessRunner processRunner;
    @Mock TrivyFsRunner trivyFsRunner;
    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock HostVulnRepository hostVulnRepository;
    @Mock ThreatIntelService threatIntel;
    @InjectMocks SnapshotAgentlessService service;

    @TempDir Path tmp;

    @Test
    void discoversVulnscanSnapMounts() throws Exception {
        Path snap = tmp.resolve("vulnscan-snap-vol-111");
        Files.createDirectories(snap);
        Files.createDirectories(tmp.resolve("other-dir"));

        Map<String, Object> res = service.discoverLocalMounts(tmp.toString());
        assertEquals(1, res.get("count"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> mounts = (List<Map<String, Object>>) res.get("mounts");
        assertTrue(mounts.get(0).get("mountPath").toString().contains("vulnscan-snap-vol-111"));
    }
}
