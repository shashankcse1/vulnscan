package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 265 (E2749–E2759). */
@Component
public class EnhancementBatchPhase265Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase265Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(265, 2749, 2759, 809,
                List.of("E2749", "E2750", "E2751", "E2752", "E2753", "E2754", "E2755", "E2756", "E2757", "E2758", "E2759"));
    }
}
