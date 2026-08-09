package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 235 (E2419–E2429). */
@Component
public class EnhancementBatchPhase235Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase235Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(235, 2419, 2429, 779,
                List.of("E2419", "E2420", "E2421", "E2422", "E2423", "E2424", "E2425", "E2426", "E2427", "E2428", "E2429"));
    }
}
