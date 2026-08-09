package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 308 (E3199–E3209). */
@Component
public class EnhancementBatchPhase308Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase308Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(308, 3199, 3209, 865,
                List.of("E3199", "E3200", "E3201", "E3202", "E3203", "E3204", "E3205", "E3206", "E3207", "E3208", "E3209"));
    }
}
