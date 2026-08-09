package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 236 (E2430–E2440). */
@Component
public class EnhancementBatchPhase236Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase236Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(236, 2430, 2440, 780,
                List.of("E2430", "E2431", "E2432", "E2433", "E2434", "E2435", "E2436", "E2437", "E2438", "E2439", "E2440"));
    }
}
