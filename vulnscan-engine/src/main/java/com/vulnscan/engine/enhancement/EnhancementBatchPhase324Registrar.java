package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 324 (E3375–E3385). */
@Component
public class EnhancementBatchPhase324Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase324Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(324, 3375, 3385, 881,
                List.of("E3375", "E3376", "E3377", "E3378", "E3379", "E3380", "E3381", "E3382", "E3383", "E3384", "E3385"));
    }
}
