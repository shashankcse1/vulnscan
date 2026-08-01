package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.cnapp.AsmDepthService;
import com.vulnscan.engine.cnapp.AsmHistoryService;
import com.vulnscan.engine.cnapp.CnappQueryLimits;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Wave 10 — ASM / exposure depth APIs (+ Wave 18 history, Wave 23 analytics).
 */
@RestController
@RequestMapping("/api/v1/cnapp/asm")
public class CnappWave10Controller {

    private final AsmDepthService asmDepthService;
    private final AsmHistoryService asmHistoryService;

    public CnappWave10Controller(AsmDepthService asmDepthService, AsmHistoryService asmHistoryService) {
        this.asmDepthService = asmDepthService;
        this.asmHistoryService = asmHistoryService;
    }

    @GetMapping("/ranked")
    public Map<String, Object> ranked(@RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return asmDepthService.ranked(CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @GetMapping("/port-taxonomy")
    public Map<String, Object> portTaxonomy() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return asmDepthService.portTaxonomy(AuthContext.tenantId());
    }

    @GetMapping("/exposure-feed")
    public Map<String, Object> exposureFeed(@RequestParam(defaultValue = "14") int days,
                                            @RequestParam(defaultValue = "40") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return asmDepthService.exposureFeed(days, CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    @PostMapping("/snapshot")
    public Map<String, Object> snapshot() {
        AuthContext.requireAtLeast(Role.ANALYST);
        return asmHistoryService.capture(AuthContext.tenantId());
    }

    @GetMapping("/history")
    public Map<String, Object> history(@RequestParam(defaultValue = "14") int days,
                                       @RequestParam(defaultValue = "40") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return asmHistoryService.history(days, CnappQueryLimits.clamp(limit), AuthContext.tenantId());
    }

    /** Wave 23 — batch timeline series (public / high-risk counts). */
    @GetMapping("/timeline")
    public Map<String, Object> timeline(@RequestParam(defaultValue = "90") int days) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return asmHistoryService.timeline(days, AuthContext.tenantId());
    }

    /** Wave 23 — prune snapshot rows older than retention (default from vulnscan.asm.retention-days). */
    @PostMapping("/prune")
    public Map<String, Object> prune(@RequestParam(required = false) Integer retentionDays) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return asmHistoryService.prune(retentionDays);
    }
}
