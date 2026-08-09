package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 521 (E5542–E5552). */
@Component
public class EnhancementBatchPhase521Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase521Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(521, 5542, 5552, 1078,
                List.of("E5542", "E5543", "E5544", "E5545", "E5546", "E5547", "E5548", "E5549", "E5550", "E5551", "E5552"));
    }
}
