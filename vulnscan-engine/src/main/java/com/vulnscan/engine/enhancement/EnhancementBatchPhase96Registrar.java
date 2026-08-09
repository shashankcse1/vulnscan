package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 96 (E0918–E0928). */
@Component
public class EnhancementBatchPhase96Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase96Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(96, 918, 928, 614,
                List.of("E0918", "E0919", "E0920", "E0921", "E0922", "E0923", "E0924", "E0925", "E0926", "E0927", "E0928"));
    }
}
