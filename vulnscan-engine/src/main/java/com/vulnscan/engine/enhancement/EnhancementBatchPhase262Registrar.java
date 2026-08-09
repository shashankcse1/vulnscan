package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 262 (E2716–E2726). */
@Component
public class EnhancementBatchPhase262Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase262Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(262, 2716, 2726, 806,
                List.of("E2716", "E2717", "E2718", "E2719", "E2720", "E2721", "E2722", "E2723", "E2724", "E2725", "E2726"));
    }
}
