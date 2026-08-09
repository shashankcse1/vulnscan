package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 249 (E2573–E2583). */
@Component
public class EnhancementBatchPhase249Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase249Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(249, 2573, 2583, 793,
                List.of("E2573", "E2574", "E2575", "E2576", "E2577", "E2578", "E2579", "E2580", "E2581", "E2582", "E2583"));
    }
}
