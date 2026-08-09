package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 371 (E3892–E3902). */
@Component
public class EnhancementBatchPhase371Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase371Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(371, 3892, 3902, 928,
                List.of("E3892", "E3893", "E3894", "E3895", "E3896", "E3897", "E3898", "E3899", "E3900", "E3901", "E3902"));
    }
}
