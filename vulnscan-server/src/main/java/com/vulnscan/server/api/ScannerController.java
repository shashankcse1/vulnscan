package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.resolve.ToolResolver;
import com.vulnscan.engine.service.MetricsService;
import com.vulnscan.engine.service.ScanService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
public class ScannerController {

    private final ScanService scanService;
    private final MetricsService metricsService;

    public ScannerController(ScanService scanService, MetricsService metricsService) {
        this.scanService = scanService;
        this.metricsService = metricsService;
    }

    @GetMapping("/scanners")
    public List<ToolResolver.ScannerInfo> scanners() {
        return scanService.scanners();
    }

    @GetMapping("/metrics/overview")
    public Map<String, Object> metrics() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return metricsService.overview(AuthContext.tenantId());
    }
}
