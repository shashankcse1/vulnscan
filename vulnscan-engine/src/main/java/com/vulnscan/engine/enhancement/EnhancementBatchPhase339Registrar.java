package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 339 (E3540–E3550). */
@Component
public class EnhancementBatchPhase339Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase339Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(339, 3540, 3550, 896,
                List.of("E3540", "E3541", "E3542", "E3543", "E3544", "E3545", "E3546", "E3547", "E3548", "E3549", "E3550"));
    }
}
