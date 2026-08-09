package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 238 (E2452–E2462). */
@Component
public class EnhancementBatchPhase238Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase238Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(238, 2452, 2462, 782,
                List.of("E2452", "E2453", "E2454", "E2455", "E2456", "E2457", "E2458", "E2459", "E2460", "E2461", "E2462"));
    }
}
