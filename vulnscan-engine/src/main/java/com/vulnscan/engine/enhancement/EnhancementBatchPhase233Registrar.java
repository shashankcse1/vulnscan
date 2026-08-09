package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 233 (E2397–E2407). */
@Component
public class EnhancementBatchPhase233Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase233Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(233, 2397, 2407, 777,
                List.of("E2397", "E2398", "E2399", "E2400", "E2401", "E2402", "E2403", "E2404", "E2405", "E2406", "E2407"));
    }
}
