package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 253 (E2617–E2627). */
@Component
public class EnhancementBatchPhase253Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase253Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(253, 2617, 2627, 797,
                List.of("E2617", "E2618", "E2619", "E2620", "E2621", "E2622", "E2623", "E2624", "E2625", "E2626", "E2627"));
    }
}
