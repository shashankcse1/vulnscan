package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 327 (E3408–E3418). */
@Component
public class EnhancementBatchPhase327Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase327Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(327, 3408, 3418, 884,
                List.of("E3408", "E3409", "E3410", "E3411", "E3412", "E3413", "E3414", "E3415", "E3416", "E3417", "E3418"));
    }
}
