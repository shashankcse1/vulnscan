package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 497 (E5278–E5288). */
@Component
public class EnhancementBatchPhase497Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase497Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(497, 5278, 5288, 1054,
                List.of("E5278", "E5279", "E5280", "E5281", "E5282", "E5283", "E5284", "E5285", "E5286", "E5287", "E5288"));
    }
}
