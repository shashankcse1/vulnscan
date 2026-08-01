package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.integrations.FaradayExportService;
import com.vulnscan.engine.sbom.BomPullService;
import com.vulnscan.engine.vex.OpenVexService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Wave 45 — export & sync lite: DT BOM pull, Faraday export, OpenVEX push.
 */
@RestController
@RequestMapping("/api/v1")
public class OssExportSyncController {

    private final BomPullService bomPullService;
    private final FaradayExportService faradayExportService;
    private final OpenVexService openVexService;

    public OssExportSyncController(BomPullService bomPullService,
                                   FaradayExportService faradayExportService,
                                   OpenVexService openVexService) {
        this.bomPullService = bomPullService;
        this.faradayExportService = faradayExportService;
        this.openVexService = openVexService;
    }

    @GetMapping("/bom/pull")
    public Map<String, Object> bomPullExport(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return bomPullService.exportLocal(AuthContext.tenantId(), limit);
    }

    @PostMapping("/bom/pull")
    public Map<String, Object> bomPull(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return bomPullService.pull(body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/integrations/faraday/export")
    public Map<String, Object> faradayExport(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return faradayExportService.export(body == null ? Map.of() : body, AuthContext.subject());
    }

    @PostMapping("/vex/push")
    public Map<String, Object> vexPush(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return openVexService.push(body == null ? Map.of() : body, AuthContext.subject());
    }
}
