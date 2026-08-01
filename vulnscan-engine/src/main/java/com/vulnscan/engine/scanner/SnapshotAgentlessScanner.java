package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.cnapp.PathToxicComboService;
import com.vulnscan.engine.cnapp.SecurityGraphService;
import com.vulnscan.engine.cnapp.SnapshotAgentlessService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
public class SnapshotAgentlessScanner implements VulnerabilityScanner {

    private static final Logger log = LoggerFactory.getLogger(SnapshotAgentlessScanner.class);

    private final SnapshotAgentlessService snapshotAgentlessService;
    private final SecurityGraphService securityGraphService;
    private final PathToxicComboService pathToxicComboService;

    public SnapshotAgentlessScanner(SnapshotAgentlessService snapshotAgentlessService,
                                    SecurityGraphService securityGraphService,
                                    PathToxicComboService pathToxicComboService) {
        this.snapshotAgentlessService = snapshotAgentlessService;
        this.securityGraphService = securityGraphService;
        this.pathToxicComboService = pathToxicComboService;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.SNAPSHOT_AGENTLESS;
    }

    @Override
    public String name() {
        return "builtin-snapshot-agentless";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        UUID tenantId = ScanTenant.from(request);
        return TenantScope.call(tenantId, () -> {
            List<FindingDraft> findings = new ArrayList<>(snapshotAgentlessService.scan(
                    request.target(),
                    request.option("profile", ""),
                    request.options()));
            try {
                Map<String, Object> enrich = securityGraphService.enrich(tenantId);
                log.info("Post-snapshot-agentless graph enrich: +{} edges", enrich.get("edgesAdded"));
            } catch (Exception e) {
                log.debug("Post-snapshot-agentless enrich skipped: {}", e.getMessage());
            }
            try {
                List<FindingDraft> toxic = pathToxicComboService.evaluate(tenantId);
                findings.addAll(toxic);
                log.info("Post-snapshot-agentless path toxic: {}", toxic.size());
            } catch (Exception e) {
                log.debug("Post-snapshot-agentless path toxic skipped: {}", e.getMessage());
            }
            return ScanResult.of(findings, "builtin-snapshot-agentless@0.1");
        });
    }
}
