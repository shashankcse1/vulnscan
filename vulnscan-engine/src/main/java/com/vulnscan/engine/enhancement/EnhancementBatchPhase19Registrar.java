package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 19 (E0071–E0081). */
@Component
public class EnhancementBatchPhase19Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase19Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(19, 71, 81, 537,
                List.of("E0071", "E0072", "E0073", "E0074", "E0075", "E0076", "E0077", "E0078", "E0079", "E0080", "E0081"));
    }
}
