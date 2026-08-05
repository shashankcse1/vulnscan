package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.CsafAdvisoryExportService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 131 — CSAF provider-metadata well-known endpoint (lite). */
@RestController
public class CsafWellKnownController {

    private final CsafAdvisoryExportService service;

    public CsafWellKnownController(CsafAdvisoryExportService service) {
        this.service = service;
    }

    @GetMapping("/.well-known/csaf/provider-metadata.json")
    public Map<String, Object> providerMetadataWellKnown() {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> meta = service.providerMetadata();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("csafExport", meta);
        return out;
    }
}
