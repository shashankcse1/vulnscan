package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 387 (E4068–E4078). */
@Component
public class EnhancementBatchPhase387Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase387Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(387, 4068, 4078, 944,
                List.of("E4068", "E4069", "E4070", "E4071", "E4072", "E4073", "E4074", "E4075", "E4076", "E4077", "E4078"));
    }
}
