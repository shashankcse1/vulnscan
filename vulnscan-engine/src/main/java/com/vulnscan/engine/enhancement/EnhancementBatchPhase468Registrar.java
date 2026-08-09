package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 468 (E4959–E4969). */
@Component
public class EnhancementBatchPhase468Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase468Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(468, 4959, 4969, 1025,
                List.of("E4959", "E4960", "E4961", "E4962", "E4963", "E4964", "E4965", "E4966", "E4967", "E4968", "E4969"));
    }
}
