package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 280 (E2914–E2924). */
@Component
public class EnhancementBatchPhase280Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase280Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(280, 2914, 2924, 824,
                List.of("E2914", "E2915", "E2916", "E2917", "E2918", "E2919", "E2920", "E2921", "E2922", "E2923", "E2924"));
    }
}
