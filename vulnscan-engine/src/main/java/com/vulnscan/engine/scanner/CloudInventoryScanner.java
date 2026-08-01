package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.cnapp.CodeToCloudService;
import com.vulnscan.engine.cnapp.PathToxicComboService;
import com.vulnscan.engine.cnapp.SecurityGraphService;
import com.vulnscan.engine.inventory.CloudInventoryService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
public class CloudInventoryScanner implements VulnerabilityScanner {

    private static final Logger log = LoggerFactory.getLogger(CloudInventoryScanner.class);

    private final CloudInventoryService inventoryService;
    private final SecurityGraphService securityGraphService;
    private final CodeToCloudService codeToCloudService;
    private final PathToxicComboService pathToxicComboService;

    public CloudInventoryScanner(CloudInventoryService inventoryService,
                                 SecurityGraphService securityGraphService,
                                 CodeToCloudService codeToCloudService,
                                 PathToxicComboService pathToxicComboService) {
        this.inventoryService = inventoryService;
        this.securityGraphService = securityGraphService;
        this.codeToCloudService = codeToCloudService;
        this.pathToxicComboService = pathToxicComboService;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.CLOUD_INVENTORY;
    }

    @Override
    public String name() {
        return "builtin-cloud-inventory";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        UUID tenantId = ScanTenant.from(request);
        return TenantScope.call(tenantId, () -> {
            List<FindingDraft> findings = new ArrayList<>(inventoryService.inventory(
                    request.target(), request.option("profile", ""), tenantId));
            try {
                Map<String, Object> enrich = securityGraphService.enrich(tenantId);
                log.info("Post-inventory graph enrich: +{} edges", enrich.get("edgesAdded"));
            } catch (Exception e) {
                log.debug("Post-inventory graph enrich skipped: {}", e.getMessage());
            }
            try {
                Map<String, Object> lineage = codeToCloudService.link(tenantId);
                log.info("Post-inventory code-to-cloud: {} links, +{} edges",
                        lineage.get("matched"), lineage.get("edgesAdded"));
            } catch (Exception e) {
                log.debug("Post-inventory code-to-cloud skipped: {}", e.getMessage());
            }
            try {
                List<FindingDraft> toxic = pathToxicComboService.evaluate(tenantId);
                findings.addAll(toxic);
                log.info("Post-inventory path toxic combos: {}", toxic.size());
            } catch (Exception e) {
                log.debug("Post-inventory path toxic skipped: {}", e.getMessage());
            }
            return ScanResult.of(findings, "builtin-cloud-inventory@0.4");
        });
    }
}
