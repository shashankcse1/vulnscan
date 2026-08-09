package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 604 (E6455–E6465). */
@Component
public class EnhancementBatchPhase604Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase604Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(604, 6455, 6465, 1161,
                List.of("E6455", "E6456", "E6457", "E6458", "E6459", "E6460", "E6461", "E6462", "E6463", "E6464", "E6465"));
    }
}
