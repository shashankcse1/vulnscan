package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 301 (E3122–E3132). */
@Component
public class EnhancementBatchPhase301Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase301Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(301, 3122, 3132, 858,
                List.of("E3122", "E3123", "E3124", "E3125", "E3126", "E3127", "E3128", "E3129", "E3130", "E3131", "E3132"));
    }
}
