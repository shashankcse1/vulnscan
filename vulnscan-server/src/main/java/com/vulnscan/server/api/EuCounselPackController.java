package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.EuCounselPackService;
import com.vulnscan.engine.tenant.TenantCryptoEnvelopeService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 183 — counsel-ready language pack lite. DISCLAIMER: not legal advice. */
@RestController
@RequestMapping("/api/v1/compliance/eu/counsel-pack")
public class EuCounselPackController {

    private final EuCounselPackService service;
    private final TenantCryptoEnvelopeService envelopeService;

    public EuCounselPackController(EuCounselPackService service,
                                   TenantCryptoEnvelopeService envelopeService) {
        this.service = service;
        this.envelopeService = envelopeService;
    }

    @GetMapping
    public Map<String, Object> pack(@RequestParam(defaultValue = "en") String lang) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.pack(AuthContext.tenantId(), lang));
    }

    /** Wave 197 — {@code envelope=true} returns the pack sealed under the calling tenant's data key. */
    @GetMapping("/export")
    public Map<String, Object> export(@RequestParam(defaultValue = "false") boolean envelope,
                                    @RequestParam(defaultValue = "en") String lang) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> data = service.export(AuthContext.tenantId(), lang);
        if (envelope) {
            return wrap(envelopeService.sealExport(
                    AuthContext.tenantId(), "EU_COUNSEL_PACK_EXPORT", data));
        }
        return wrap(data);
    }

    /** Wave 282/287 — counsel gap-brief memo (not legal advice). */
    @PostMapping("/gap-brief")
    public Map<String, Object> gapBrief(@RequestParam(defaultValue = "en") String lang) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.gapBrief(AuthContext.tenantId(), lang));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("euCounselPack", data);
        return out;
    }
}
