package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 508 (E5399–E5409). */
@Component
public class EnhancementBatchPhase508Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase508Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(508, 5399, 5409, 1065,
                List.of("E5399", "E5400", "E5401", "E5402", "E5403", "E5404", "E5405", "E5406", "E5407", "E5408", "E5409"));
    }
}
