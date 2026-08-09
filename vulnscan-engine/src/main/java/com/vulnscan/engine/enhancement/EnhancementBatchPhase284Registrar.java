package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 284 (E2958–E2968). */
@Component
public class EnhancementBatchPhase284Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase284Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(284, 2958, 2968, 828,
                List.of("E2958", "E2959", "E2960", "E2961", "E2962", "E2963", "E2964", "E2965", "E2966", "E2967", "E2968"));
    }
}
