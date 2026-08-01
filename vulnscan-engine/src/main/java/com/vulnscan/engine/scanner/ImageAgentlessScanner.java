package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.cnapp.ImageAgentlessService;
import com.vulnscan.engine.cnapp.PathToxicComboService;
import com.vulnscan.engine.cnapp.SecurityGraphService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
public class ImageAgentlessScanner implements VulnerabilityScanner {

    private static final Logger log = LoggerFactory.getLogger(ImageAgentlessScanner.class);

    private final ImageAgentlessService imageAgentlessService;
    private final SecurityGraphService securityGraphService;
    private final PathToxicComboService pathToxicComboService;

    public ImageAgentlessScanner(ImageAgentlessService imageAgentlessService,
                                 SecurityGraphService securityGraphService,
                                 PathToxicComboService pathToxicComboService) {
        this.imageAgentlessService = imageAgentlessService;
        this.securityGraphService = securityGraphService;
        this.pathToxicComboService = pathToxicComboService;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.IMAGE_AGENTLESS;
    }

    @Override
    public String name() {
        return "builtin-image-agentless";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        UUID tenantId = ScanTenant.from(request);
        return TenantScope.call(tenantId, () -> {
            List<FindingDraft> findings = new ArrayList<>(imageAgentlessService.scan(
                    request.target(), request.option("profile", "")));
            try {
                Map<String, Object> enrich = securityGraphService.enrich(tenantId);
                log.info("Post-image-agentless graph enrich: +{} edges", enrich.get("edgesAdded"));
            } catch (Exception e) {
                log.debug("Post-image-agentless enrich skipped: {}", e.getMessage());
            }
            try {
                List<FindingDraft> toxic = pathToxicComboService.evaluate(tenantId);
                findings.addAll(toxic);
                log.info("Post-image-agentless path toxic: {}", toxic.size());
            } catch (Exception e) {
                log.debug("Post-image-agentless path toxic skipped: {}", e.getMessage());
            }
            return ScanResult.of(findings, "builtin-image-agentless@0.1");
        });
    }
}
