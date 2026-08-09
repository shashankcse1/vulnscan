package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 256 (E2650–E2660). */
@Component
public class EnhancementBatchPhase256Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase256Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(256, 2650, 2660, 800,
                List.of("E2650", "E2651", "E2652", "E2653", "E2654", "E2655", "E2656", "E2657", "E2658", "E2659", "E2660"));
    }
}
