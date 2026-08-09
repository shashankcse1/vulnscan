package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 441 (E4662–E4672). */
@Component
public class EnhancementBatchPhase441Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase441Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(441, 4662, 4672, 998,
                List.of("E4662", "E4663", "E4664", "E4665", "E4666", "E4667", "E4668", "E4669", "E4670", "E4671", "E4672"));
    }
}
