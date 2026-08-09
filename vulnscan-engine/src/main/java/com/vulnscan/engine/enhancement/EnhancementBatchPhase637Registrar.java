package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 637 (E6818–E6828). */
@Component
public class EnhancementBatchPhase637Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase637Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(637, 6818, 6828, 1194,
                List.of("E6818", "E6819", "E6820", "E6821", "E6822", "E6823", "E6824", "E6825", "E6826", "E6827", "E6828"));
    }
}
