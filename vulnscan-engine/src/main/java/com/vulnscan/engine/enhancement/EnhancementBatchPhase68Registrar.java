package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 68 (E0610–E0620). */
@Component
public class EnhancementBatchPhase68Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase68Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(68, 610, 620, 586,
                List.of("E0610", "E0611", "E0612", "E0613", "E0614", "E0615", "E0616", "E0617", "E0618", "E0619", "E0620"));
    }
}
