package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 57 (E0489–E0499). */
@Component
public class EnhancementBatchPhase57Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase57Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(57, 489, 499, 575,
                List.of("E0489", "E0490", "E0491", "E0492", "E0493", "E0494", "E0495", "E0496", "E0497", "E0498", "E0499"));
    }
}
