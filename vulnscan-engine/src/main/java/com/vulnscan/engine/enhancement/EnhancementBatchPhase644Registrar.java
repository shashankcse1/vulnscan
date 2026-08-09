package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 644 (E6895–E6905). */
@Component
public class EnhancementBatchPhase644Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase644Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(644, 6895, 6905, 1201,
                List.of("E6895", "E6896", "E6897", "E6898", "E6899", "E6900", "E6901", "E6902", "E6903", "E6904", "E6905"));
    }
}
