package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 377 (E3958–E3968). */
@Component
public class EnhancementBatchPhase377Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase377Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(377, 3958, 3968, 934,
                List.of("E3958", "E3959", "E3960", "E3961", "E3962", "E3963", "E3964", "E3965", "E3966", "E3967", "E3968"));
    }
}
