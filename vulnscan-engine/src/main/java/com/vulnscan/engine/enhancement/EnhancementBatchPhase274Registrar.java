package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 274 (E2848–E2858). */
@Component
public class EnhancementBatchPhase274Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase274Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(274, 2848, 2858, 818,
                List.of("E2848", "E2849", "E2850", "E2851", "E2852", "E2853", "E2854", "E2855", "E2856", "E2857", "E2858"));
    }
}
